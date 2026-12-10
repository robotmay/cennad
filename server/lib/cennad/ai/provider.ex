defmodule Cennad.AI.Provider do
  @moduledoc """
  Behaviour and dynamic resolver for pluggable LLM chat classification, Playbook distillation,
  and optional embedding generation.

  Supports both server-wide generic `LLM_*` defaults and per-user Vault-encrypted LLM settings
  (`"server_default"` | `"on_device"` | `"custom"` | `"disabled"`), enabling public Cennad instances
  where each user supplies their own OpenAI-compatible or Anthropic provider (or uses On-Device Apple Intelligence)
  without server operator cost.
  """

  alias Cennad.Accounts

  @callback classify_email(map(), map()) ::
              {:ok,
               %{
                 category_slug: String.t(),
                 priority: String.t(),
                 spam_score: float(),
                 reasoning: String.t(),
                 model_used: String.t()
               }}
              | {:error, term()}

  @callback embed_text(String.t(), map()) :: {:ok, [float()]} | {:error, term()}

  @callback distill_playbook(map(), map()) ::
              {:ok, %{markdown: String.t(), model_used: String.t()}} | {:error, term()}

  @callback translate_email(map(), map()) ::
              {:ok,
               %{
                 translated_subject: String.t(),
                 translated_body: String.t(),
                 detected_language: String.t(),
                 model_used: String.t()
               }}
              | {:error, term()}

  @doc """
  Returns true when this Cennad server has a server-wide LLM API key configured, allowing
  users in `"server_default"` mode to get AI sorting without supplying their own key.
  """
  @spec server_llm_available?() :: boolean()
  def server_llm_available? do
    {_mod, cfg} = server_default_config()
    non_empty(Map.get(cfg, :api_key)) != nil
  end

  @doc """
  Returns the default classification mode for users who have not selected a custom/disabled mode:
  `"server_default"` when a server-wide LLM key is configured, otherwise `"on_device"`.
  """
  @spec default_mode() :: String.t()
  def default_mode do
    if server_llm_available?(), do: "server_default", else: "on_device"
  end

  @spec resolve(map()) :: {module(), map()}
  def resolve(overrides \\ %{}) do
    {default_mod, base_cfg} = server_default_config()
    norm_overrides = normalize_overrides(overrides)
    merged = Map.merge(base_cfg, norm_overrides)

    mod =
      case Map.get(merged, :provider) do
        m when is_atom(m) and not is_nil(m) -> m
        "anthropic" -> Cennad.AI.Anthropic
        "openai_compatible" -> Cennad.AI.OpenAICompatible
        _ -> default_mod
      end

    {mod, merged}
  end

  @doc """
  Resolves the effective `{provider_module, config_map}` for `user_id`, respecting:
  1. Explicit call-site / test overrides (`:req_options`, `:api_key`, etc.) when non-empty
  2. The user's synced encrypted LLM preference (`"custom"`, `"disabled"`, `"on_device"`, or `"server_default"`)
  3. The server's default `:ai` / `LLM_*` configuration
  """
  @spec resolve_for_user(Ecto.UUID.t(), map()) :: {module(), map()}
  def resolve_for_user(user_id, overrides \\ %{}) when is_binary(user_id) do
    has_atom_override? = is_map(overrides) and Enum.any?(Map.keys(overrides), &is_atom/1)
    norm_overrides = normalize_overrides(overrides)

    if has_atom_override? and explicit_override?(norm_overrides) do
      resolve(norm_overrides)
    else
      user_llm = Accounts.get_raw_llm_settings(user_id)

      case Map.get(user_llm, "mode") || default_mode() do
        "disabled" ->
          {Cennad.AI.OpenAICompatible, %{disabled: true}}

        "on_device" ->
          {Cennad.AI.OpenAICompatible, %{on_device: true}}

        "custom" ->
          provider_name = Map.get(user_llm, "provider", "openai_compatible")
          mod = provider_module(provider_name)

          default_url =
            if provider_name == "anthropic",
              do: "https://api.anthropic.com/v1",
              else: "https://api.openai.com/v1"

          default_model =
            if provider_name == "anthropic",
              do: "claude-haiku-4-5",
              else: "gpt-4o-mini"

          chat_model = non_empty(Map.get(user_llm, "model")) || default_model

          cfg = %{
            provider: mod,
            base_url: non_empty(Map.get(user_llm, "base_url")) || default_url,
            api_key: non_empty(Map.get(user_llm, "api_key")),
            chat_model: chat_model,
            distill_model: chat_model,
            embedding_model: non_empty(Map.get(user_llm, "embedding_model")),
            enforce_ssrf: not Application.get_env(:cennad, :allow_local_mail_endpoints, false)
          }

          if is_nil(cfg.api_key) do
            {mod, Map.put(cfg, :missing_custom_key, true)}
          else
            {mod, cfg}
          end

        _ ->
          if server_llm_available?() do
            resolve(%{})
          else
            {Cennad.AI.OpenAICompatible, %{on_device: true}}
          end
      end
    end
  end

  @doc """
  Runs a lightweight live verification probe against a candidate user LLM configuration
  (after SSRF validation) so the Settings UI can confirm connectivity and credentials.
  """
  @spec test_connection(map(), keyword()) :: {:ok, map()} | {:error, String.t()}
  def test_connection(llm_config, opts \\ []) when is_map(llm_config) do
    provider_name =
      case Map.get(llm_config, "provider") || Map.get(llm_config, :provider) do
        "anthropic" -> "anthropic"
        _ -> "openai_compatible"
      end

    mod = provider_module(provider_name)

    default_url =
      if provider_name == "anthropic",
        do: "https://api.anthropic.com/v1",
        else: "https://api.openai.com/v1"

    default_model =
      if provider_name == "anthropic",
        do: "claude-haiku-4-5",
        else: "gpt-4o-mini"

    base_url =
      non_empty(Map.get(llm_config, "base_url") || Map.get(llm_config, :base_url)) || default_url

    model =
      non_empty(Map.get(llm_config, "model") || Map.get(llm_config, :model)) || default_model

    api_key = non_empty(Map.get(llm_config, "api_key") || Map.get(llm_config, :api_key))
    req_options = Keyword.get(opts, :req_options, [])

    enforce_ssrf? =
      Keyword.get(
        opts,
        :enforce_ssrf,
        not Application.get_env(:cennad, :allow_local_mail_endpoints, false)
      )

    cond do
      is_nil(api_key) and Keyword.get(req_options, :plug) == nil ->
        {:error, "An API key is required to test a custom LLM provider."}

      enforce_ssrf? and Cennad.Privacy.ImageProxy.validate_public_url(base_url) != :ok ->
        {:error, "Base URL must be a public https:// endpoint on port 443."}

      true ->
        probe_bundle = %{
          categories: [
            %{
              slug: "personal",
              name: "People",
              ai_description: "Direct 1:1 emails written by a real human being."
            },
            %{
              slug: "transactional",
              name: "Transactional",
              ai_description: "Automated receipts and service notices."
            }
          ],
          playbook_markdown: nil,
          signals: %{
            from_domain: "example.com",
            sender_in_user_contacts: true,
            trust_level: "verified",
            spf: "pass",
            dkim: "pass",
            dmarc: "pass",
            prompt_manipulation_signals: []
          },
          similar_examples: [],
          from_display: "Alice <alice@example.com>",
          subject: "Coffee tomorrow?",
          body_excerpt: "Are we still on for coffee at 10am?"
        }

        cfg = %{
          base_url: base_url,
          api_key: api_key,
          chat_model: model,
          enforce_ssrf: enforce_ssrf?,
          req_options: req_options
        }

        case mod.classify_email(probe_bundle, cfg) do
          {:ok, res} ->
            {:ok,
             %{provider: provider_name, model: res.model_used, category_slug: res.category_slug}}

          {:error, :unsafe_llm_endpoint} ->
            {:error, "Base URL must resolve exclusively to public HTTPS addresses."}

          {:error, {:ai_http_error, status, body}} ->
            detail = extract_upstream_error(body)

            {:error,
             "Provider returned HTTP #{status}#{if detail != "", do: ": #{detail}", else: "."}"}

          {:error, {:invalid_ai_json, _}} ->
            {:error, "Connected to model, but it did not return valid classification JSON."}

          {:error, :missing_ai_api_key} ->
            {:error, "An API key is required to test this LLM provider."}

          {:error, {:ai_transport_error, reason}} ->
            {:error, "Could not reach LLM provider (#{format_transport_error(reason)})."}

          {:error, _reason} ->
            {:error, "Failed to connect to the LLM provider."}
        end
    end
  end

  defp format_transport_error(reason) when is_atom(reason), do: Atom.to_string(reason)
  defp format_transport_error(%{reason: reason}) when is_atom(reason), do: Atom.to_string(reason)
  defp format_transport_error(_), do: "network_error"

  defp server_default_config do
    app_cfg = Application.get_env(:cennad, :ai, []) |> Map.new()

    env_provider = non_empty(System.get_env("LLM_PROVIDER"))
    env_key = non_empty(System.get_env("LLM_API_KEY"))
    legacy_hz_key = non_empty(System.get_env("HETZNER_AI_API_KEY"))
    anthropic_key = non_empty(System.get_env("ANTHROPIC_API_KEY"))
    openai_key = non_empty(System.get_env("OPENAI_API_KEY"))

    provider_name =
      cond do
        env_provider in ["anthropic", "openai_compatible"] -> env_provider
        is_nil(env_key) and not is_nil(anthropic_key) and is_nil(legacy_hz_key) -> "anthropic"
        true -> to_string(Map.get(app_cfg, :provider_name, "openai_compatible"))
      end

    mod =
      Application.get_env(:cennad, :ai_provider) ||
        Map.get(app_cfg, :provider) ||
        provider_module(provider_name)

    # Preserve seamless backwards-compatibility when a deployment only set HETZNER_AI_API_KEY
    using_legacy_hz? =
      is_nil(env_key) and is_nil(non_empty(System.get_env("LLM_BASE_URL"))) and
        not is_nil(legacy_hz_key)

    default_url =
      cond do
        using_legacy_hz? -> "https://inference.hetzner.com/v1"
        provider_name == "anthropic" -> "https://api.anthropic.com/v1"
        true -> Map.get(app_cfg, :base_url) || "https://api.openai.com/v1"
      end

    default_chat_model =
      cond do
        using_legacy_hz? -> "z-ai/glm-5.3-flash"
        provider_name == "anthropic" -> "claude-haiku-4-5"
        true -> Map.get(app_cfg, :chat_model) || "gpt-4o-mini"
      end

    default_distill_model =
      cond do
        using_legacy_hz? -> "z-ai/glm-5.3"
        true -> nil
      end

    default_embed_model =
      cond do
        using_legacy_hz? -> "baai/bge-m3"
        true -> Map.get(app_cfg, :embedding_model)
      end

    chat_model =
      non_empty(System.get_env("LLM_MODEL")) ||
        non_empty(System.get_env("LLM_CHAT_MODEL")) ||
        default_chat_model

    distill_model =
      non_empty(System.get_env("LLM_DISTILL_MODEL")) ||
        default_distill_model ||
        Map.get(app_cfg, :distill_model) ||
        chat_model

    embedding_model =
      case System.get_env("LLM_EMBEDDING_MODEL") do
        nil -> default_embed_model
        raw -> non_empty(raw)
      end

    api_key =
      env_key ||
        Map.get(app_cfg, :api_key) ||
        legacy_hz_key ||
        openai_key ||
        anthropic_key

    base_url =
      non_empty(System.get_env("LLM_BASE_URL")) ||
        default_url

    {mod,
     Map.merge(app_cfg, %{
       provider: mod,
       base_url: base_url,
       api_key: api_key,
       chat_model: chat_model,
       distill_model: distill_model,
       embedding_model: embedding_model
     })}
  end

  defp provider_module("anthropic"), do: Cennad.AI.Anthropic
  defp provider_module(_), do: Cennad.AI.OpenAICompatible

  defp explicit_override?(norm) when is_map(norm) do
    Map.has_key?(norm, :req_options) or
      non_empty(Map.get(norm, :api_key)) != nil or
      Map.has_key?(norm, :provider) or
      non_empty(Map.get(norm, :base_url)) != nil or
      non_empty(Map.get(norm, :chat_model)) != nil
  end

  defp normalize_overrides(map) when is_map(map) do
    Enum.reduce(map, %{}, fn
      {"provider", v}, acc when v in ["openai_compatible", "anthropic"] ->
        Map.put(acc, :provider, v)

      {"base_url", v}, acc when is_binary(v) and v != "" ->
        Map.put(acc, :base_url, v)

      {"api_key", v}, acc when is_binary(v) and v != "" ->
        Map.put(acc, :api_key, v)

      {"chat_model", v}, acc when is_binary(v) and v != "" ->
        Map.put(acc, :chat_model, v)

      {"model", v}, acc when is_binary(v) and v != "" ->
        Map.put(acc, :chat_model, v)

      {"distill_model", v}, acc when is_binary(v) and v != "" ->
        Map.put(acc, :distill_model, v)

      {"embedding_model", v}, acc when is_binary(v) ->
        Map.put(acc, :embedding_model, v)

      {k, v}, acc when is_atom(k) and not is_nil(v) ->
        Map.put(acc, k, v)

      _, acc ->
        acc
    end)
  end

  defp normalize_overrides(_), do: %{}

  defp extract_upstream_error(%{"error" => %{"message" => msg}}) when is_binary(msg),
    do: String.slice(msg, 0, 200)

  defp extract_upstream_error(%{"error" => msg}) when is_binary(msg),
    do: String.slice(msg, 0, 200)

  defp extract_upstream_error(%{"message" => msg}) when is_binary(msg),
    do: String.slice(msg, 0, 200)

  defp extract_upstream_error(_), do: ""

  defp non_empty(val) when is_binary(val) do
    trimmed = String.trim(val)
    if trimmed == "", do: nil, else: trimmed
  end

  defp non_empty(_), do: nil
end
