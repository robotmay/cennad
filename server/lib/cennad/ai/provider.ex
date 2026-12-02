defmodule Cennad.AI.Provider do
  @moduledoc """
  Behaviour for pluggable LLM chat classification, Playbook distillation,
  and embedding generation.
  """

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

  @spec resolve(map()) :: {module(), map()}
  def resolve(overrides \\ %{}) do
    base_cfg =
      Application.get_env(:cennad, :ai, [])
      |> Map.new()
      |> Map.merge(stringify_or_atomize(overrides))

    mod =
      Map.get(base_cfg, :provider) ||
        Application.get_env(:cennad, :ai_provider, Cennad.AI.OpenAICompatible)

    {mod, base_cfg}
  end

  defp stringify_or_atomize(map) when is_map(map) do
    Enum.reduce(map, %{}, fn
      {"base_url", v}, acc -> Map.put(acc, :base_url, v)
      {"api_key", v}, acc -> Map.put(acc, :api_key, v)
      {"chat_model", v}, acc -> Map.put(acc, :chat_model, v)
      {"distill_model", v}, acc -> Map.put(acc, :distill_model, v)
      {"embedding_model", v}, acc -> Map.put(acc, :embedding_model, v)
      {k, v}, acc when is_atom(k) -> Map.put(acc, k, v)
      _, acc -> acc
    end)
  end
end
