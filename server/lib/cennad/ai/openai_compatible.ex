defmodule Cennad.AI.OpenAICompatible do
  @moduledoc """
  Generic OpenAI-compatible Chat Completions (`/v1/chat/completions`) and optional Embeddings
  (`/v1/embeddings`) client.

  Works with OpenAI, OpenRouter, Mistral, Groq, Together, DeepSeek, EU inference APIs,
  and self-hosted vLLM / Ollama / LiteLLM endpoints. Places invariant instructions, user
  categories, and the Triage Playbook in the leading `system` prompt so provider prompt
  caches stay warm across runs.
  """
  @behaviour Cennad.AI.Provider

  alias Cennad.AI.Prompts
  alias Cennad.Privacy.ImageProxy

  @default_base_url "https://api.openai.com/v1"
  @default_chat_model "gpt-4o-mini"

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

    base_messages = [
      %{role: "system", content: system_prompt},
      %{role: "user", content: user_prompt}
    ]

    payload =
      %{
        model: model,
        temperature: 0.0,
        response_format: %{type: "json_object"},
        messages: base_messages
      }
      |> maybe_put_low_reasoning(model)

    resp_result =
      case post_json("/chat/completions", payload, config) do
        {:error, {:ai_http_error, 400, err_body}} = err ->
          if inspect(err_body) =~ "response_format" do
            post_json("/chat/completions", Map.delete(payload, :response_format), config)
          else
            err
          end

        other ->
          other
      end

    with {:ok, resp_body} <- resp_result,
         {:ok, content} <- extract_chat_content(resp_body) do
      used_model = to_string(resp_body["model"] || model)
      Prompts.parse_classification_response(content, used_model)
    end
  end

  @impl true
  def embed_text(text, config) when is_binary(text) do
    case non_empty(Map.get(config, :embedding_model)) do
      nil ->
        {:error, :embeddings_not_configured}

      model ->
        payload = %{
          model: model,
          input: String.slice(text, 0, 6_000)
        }

        with {:ok, %{"data" => [%{"embedding" => vector} | _]}} when is_list(vector) <-
               post_json("/embeddings", payload, config) do
          {:ok, Enum.map(vector, &(&1 * 1.0))}
        else
          {:ok, unexpected} -> {:error, {:invalid_embedding_response, unexpected}}
          {:error, reason} -> {:error, reason}
        end
    end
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
      temperature: 0.2,
      messages: [
        %{role: "system", content: system_prompt},
        %{role: "user", content: user_prompt}
      ]
    }

    with {:ok, resp_body} <- post_json("/chat/completions", payload, config),
         {:ok, markdown} <- extract_chat_content(resp_body) do
      {:ok,
       %{
         markdown: String.trim(markdown),
         model_used: to_string(resp_body["model"] || model)
       }}
    end
  end

  @impl true
  def translate_email(bundle, config) do
    model = non_empty(Map.get(config, :chat_model)) || @default_chat_model
    {system_prompt, user_prompt} = Prompts.build_translation_prompts(bundle)

    payload =
      %{
        model: model,
        temperature: 0.1,
        response_format: %{type: "json_object"},
        messages: [
          %{role: "system", content: system_prompt},
          %{role: "user", content: user_prompt}
        ]
      }
      |> maybe_put_low_reasoning(model)

    resp_result =
      case post_json("/chat/completions", payload, config, receive_timeout: 60_000) do
        {:error, {:ai_http_error, 400, err_body}} = err ->
          if inspect(err_body) =~ "response_format" do
            post_json(
              "/chat/completions",
              Map.delete(payload, :response_format),
              config,
              receive_timeout: 60_000
            )
          else
            err
          end

        other ->
          other
      end

    with {:ok, resp_body} <- resp_result,
         {:ok, content} <- extract_chat_content(resp_body) do
      used_model = to_string(resp_body["model"] || model)
      Prompts.parse_translation_response(content, used_model)
    end
  end

  @max_llm_response_bytes 2 * 1024 * 1024

  defp post_json(path, payload, config, opts \\ []) do
    timeout_ms = Keyword.get(opts, :receive_timeout, 25_000)
    base_url =
      (non_empty(Map.get(config, :base_url)) || @default_base_url)
      |> String.trim_trailing("/")

    api_key =
      if Map.has_key?(config, :api_key) do
        non_empty(Map.get(config, :api_key))
      else
        non_empty(System.get_env("LLM_API_KEY")) ||
          non_empty(System.get_env("OPENAI_API_KEY"))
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
        headers =
          [{"content-type", "application/json"}] ++
            if is_binary(api_key) and api_key != "" do
              [{"authorization", "Bearer #{api_key}"}]
            else
              []
            end

        case resolver_opts do
          {:ok, target} ->
            with {:ok, json_body} <- Jason.encode(payload) do
              post_pinned_with_retry(target, headers, json_body, 3, timeout_ms)
            else
              _ -> {:error, :invalid_ai_payload}
            end

          :skip ->
            collector = fn {:data, chunk}, {req, resp} ->
              prev = Req.Response.get_private(resp, :acc_bytes, <<>>)

              if byte_size(prev) + byte_size(chunk) > @max_llm_response_bytes do
                {:halt, {req, Req.Response.put_private(resp, :too_large, true)}}
              else
                {:cont, {req, Req.Response.put_private(resp, :acc_bytes, prev <> chunk)}}
              end
            end

            req_opts =
              [
                url: base_url <> path,
                json: payload,
                headers: headers,
                redirect: false,
                compressed: false,
                decode_body: false,
                receive_timeout: timeout_ms,
                retry: if(has_test_plug?, do: false, else: :transient),
                max_retries: if(has_test_plug?, do: 0, else: 3),
                into: collector
              ] ++ extra_req_opts

            case Req.post(req_opts) do
              {:ok, %Req.Response{} = resp} ->
                if Req.Response.get_private(resp, :too_large, false) do
                  {:error, {:ai_transport_error, :response_too_large}}
                else
                  raw = Req.Response.get_private(resp, :acc_bytes, <<>>)
                  decoded = if(raw != "", do: Jason.decode(raw), else: {:ok, resp.body})

                  case {resp.status, decoded} do
                    {status, {:ok, body}} when status in 200..299 and is_map(body) ->
                      {:ok, body}

                    {status, {:ok, body}} ->
                      {:error, {:ai_http_error, status, body}}

                    {status, _} ->
                      {:error, {:ai_http_error, status, resp.body}}
                  end
                end

              {:error, reason} ->
                {:error, {:ai_transport_error, reason}}
            end
        end
    end
  end

  defp post_pinned_with_retry(target, headers, json_body, attempts_left, timeout_ms) do
    case Cennad.HTTP.PinnedClient.request(:post, target,
           headers: headers,
           body: json_body,
           max_bytes: @max_llm_response_bytes,
           receive_timeout: timeout_ms
         ) do
      {:ok, %{status: status, body: raw}} when status in 200..299 ->
        case Jason.decode(raw) do
          {:ok, body} when is_map(body) -> {:ok, body}
          _ -> {:error, {:invalid_chat_response, :invalid_json}}
        end

      {:ok, %{status: status, body: raw}} ->
        if status in [408, 429, 500, 502, 503, 504] and attempts_left > 1 do
          Process.sleep(300)
          post_pinned_with_retry(target, headers, json_body, attempts_left - 1, timeout_ms)
        else
          parsed =
            case Jason.decode(raw) do
              {:ok, m} -> m
              _ -> raw
            end

          {:error, {:ai_http_error, status, parsed}}
        end

      {:error, reason} when reason in [:timeout, :closed] and attempts_left > 1 ->
        Process.sleep(300)
        post_pinned_with_retry(target, headers, json_body, attempts_left - 1, timeout_ms)

      {:error, reason} ->
        {:error, {:ai_transport_error, reason}}
    end
  end

  defp extract_chat_content(%{"choices" => [%{"message" => %{"content" => content}} | _]})
       when is_binary(content) do
    {:ok, content}
  end

  defp extract_chat_content(other), do: {:error, {:invalid_chat_response, other}}

  defp maybe_put_low_reasoning(payload, model) when is_binary(model) do
    if String.contains?(String.downcase(model), "glm-5.3") do
      Map.put(payload, :reasoning_effort, "low")
    else
      payload
    end
  end

  defp non_empty(val) when is_binary(val) do
    trimmed = String.trim(val)
    if trimmed == "", do: nil, else: trimmed
  end

  defp non_empty(_), do: nil
end
