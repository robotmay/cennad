defmodule Cennad.AI.Anthropic do
  @moduledoc """
  Anthropic Messages API client (`/v1/messages`, `anthropic-version: 2023-06-01`) for email
  classification and Triage Playbook distillation.

  Uses the same hardened prompt builder (`Cennad.AI.Prompts`) and SSRF public-endpoint
  protections as `Cennad.AI.OpenAICompatible`. Since Anthropic does not expose a native
  `/embeddings` endpoint, `embed_text/2` returns `{:error, :embeddings_not_supported}` so
  triage seamlessly relies on Layer 1 rules/contacts + the distilled Playbook + Claude.
  """
  @behaviour Cennad.AI.Provider

  alias Cennad.AI.Prompts
  alias Cennad.Privacy.ImageProxy

  @default_base_url "https://api.anthropic.com/v1"
  @default_chat_model "claude-haiku-4-5"
  @anthropic_version "2023-06-01"

  @impl true
  def classify_email(bundle, config) do
    model = non_empty(Map.get(config, :chat_model)) || @default_chat_model

    system_prompt =
      Prompts.build_triage_system_prompt(
        bundle.categories,
        bundle.playbook_markdown,
        bundle[:account_context],
        bundle[:global_context]
      )

    user_prompt = Prompts.build_triage_user_prompt(bundle)

    payload = %{
      model: model,
      max_tokens: 512,
      temperature: 0.0,
      system: system_prompt,
      messages: [
        %{role: "user", content: user_prompt}
      ]
    }

    with {:ok, resp_body} <- post_json("/messages", payload, config),
         {:ok, content} <- extract_message_text(resp_body) do
      used_model = to_string(resp_body["model"] || model)
      Prompts.parse_classification_response(content, used_model)
    end
  end

  @impl true
  def embed_text(_text, _config) do
    {:error, :embeddings_not_supported}
  end

  @impl true
  def distill_playbook(bundle, config) do
    model =
      non_empty(Map.get(config, :distill_model)) ||
        non_empty(Map.get(config, :chat_model)) ||
        @default_chat_model

    {system_prompt, user_prompt} = Prompts.build_distill_prompts(bundle)

    payload = %{
      model: model,
      max_tokens: 1024,
      temperature: 0.2,
      system: system_prompt,
      messages: [
        %{role: "user", content: user_prompt}
      ]
    }

    with {:ok, resp_body} <- post_json("/messages", payload, config),
         {:ok, markdown} <- extract_message_text(resp_body) do
      {:ok,
       %{
         markdown: String.trim(markdown),
         model_used: to_string(resp_body["model"] || model)
       }}
    end
  end

  defp post_json(path, payload, config) do
    base_url =
      (non_empty(Map.get(config, :base_url)) || @default_base_url)
      |> String.trim_trailing("/")
      |> normalize_anthropic_base_url()

    api_key =
      if Map.has_key?(config, :api_key) do
        non_empty(Map.get(config, :api_key))
      else
        non_empty(System.get_env("LLM_API_KEY")) ||
          non_empty(System.get_env("ANTHROPIC_API_KEY"))
      end

    extra_req_opts = Map.get(config, :req_options, [])
    has_test_plug? = Keyword.get(extra_req_opts, :plug) != nil

    enforce_ssrf? =
      Map.get(
        config,
        :enforce_ssrf,
        not Application.get_env(:cennad, :allow_local_mail_endpoints, false)
      ) and
        not has_test_plug?

    resolver_opts =
      if enforce_ssrf? do
        ImageProxy.resolve_validated_public_target(base_url <> path, disallow_query: true)
      else
        :skip
      end

    cond do
      is_nil(api_key) and not has_test_plug? ->
        {:error, :missing_ai_api_key}

      match?({:error, _}, resolver_opts) ->
        {:error, :unsafe_llm_endpoint}

      true ->
        {target_url, connect_opts, host_headers} =
          case resolver_opts do
            {:ok, %{uri: uri, host: host, pinned_ip: pinned_ip}} ->
              ip_host = format_pinned_ip(pinned_ip)
              {URI.to_string(%{uri | host: ip_host}), [hostname: host], [{"host", host}]}

            :skip ->
              {base_url <> path, [], []}
          end

        headers =
          host_headers ++
            [
              {"anthropic-version", @anthropic_version},
              {"content-type", "application/json"}
            ] ++
            if(is_binary(api_key) and api_key != "", do: [{"x-api-key", api_key}], else: [])

        req_opts =
          [
            url: target_url,
            json: payload,
            headers: headers,
            redirect: false,
            receive_timeout: 25_000,
            retry: if(has_test_plug?, do: false, else: :transient),
            max_retries: if(has_test_plug?, do: 0, else: 2)
          ]
          |> then(fn opts ->
            if connect_opts != [],
              do: Keyword.put(opts, :connect_options, connect_opts),
              else: opts
          end)
          |> Kernel.++(extra_req_opts)

        case Req.post(req_opts) do
          {:ok, %Req.Response{status: status, body: body}}
          when status in 200..299 and is_map(body) ->
            {:ok, body}

          {:ok, %Req.Response{status: status, body: body}} ->
            {:error, {:ai_http_error, status, body}}

          {:error, reason} ->
            {:error, {:ai_transport_error, reason}}
        end
    end
  end

  defp normalize_anthropic_base_url(url) do
    # Accept either `https://api.anthropic.com` or `https://api.anthropic.com/v1` smoothly
    case URI.parse(url) do
      %URI{path: path} when path in [nil, "", "/"] -> url <> "/v1"
      _ -> url
    end
  end

  defp extract_message_text(%{"content" => blocks}) when is_list(blocks) do
    text =
      blocks
      |> Enum.flat_map(fn
        %{"type" => "text", "text" => t} when is_binary(t) -> [t]
        %{"text" => t} when is_binary(t) -> [t]
        _ -> []
      end)
      |> Enum.join("\n")

    if String.trim(text) != "" do
      {:ok, text}
    else
      {:error, {:invalid_chat_response, blocks}}
    end
  end

  defp extract_message_text(other), do: {:error, {:invalid_chat_response, other}}

  defp format_pinned_ip({_, _, _, _} = v4), do: :inet.ntoa(v4) |> to_string()
  defp format_pinned_ip(v6), do: "[#{:inet.ntoa(v6)}]"

  defp non_empty(val) when is_binary(val) do
    trimmed = String.trim(val)
    if trimmed == "", do: nil, else: trimmed
  end

  defp non_empty(_), do: nil
end
