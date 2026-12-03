defmodule CennadWeb.RuntimeDashboardPage do
  @moduledoc """
  Custom `Phoenix.LiveDashboard` page displaying Cennad's per-user OTP supervision tree
  status, Oban retry queue health, and configured AI provider metadata (never exposing
  decrypted user data).
  """
  use Phoenix.LiveDashboard.PageBuilder

  alias Cennad.Accounts.User
  alias Cennad.Repo

  @impl true
  def menu_link(_, _) do
    {:ok, "Cennad Runtime"}
  end

  @impl true
  def render(assigns) do
    stats = collect_runtime_stats()
    assigns = assign(assigns, :stats, stats)

    ~H"""
    <div class="row">
      <div class="col-sm-6 mb-4">
        <div class="card">
          <div class="card-body">
            <h5 class="card-title">OTP Isolation &amp; IMAP Runtime</h5>
            <ul class="list-unstyled mb-0">
              <li><strong>Active User Supervision Trees:</strong> {@stats.active_user_trees}</li>
              <li><strong>Active Account Supervisors:</strong> {@stats.active_account_trees}</li>
              <li><strong>IMAP IDLE Watchers Registered:</strong> {@stats.idle_workers}</li>
              <li><strong>Registered Users (DB):</strong> {@stats.total_users}</li>
            </ul>
          </div>
        </div>
      </div>

      <div class="col-sm-6 mb-4">
        <div class="card">
          <div class="card-body">
            <h5 class="card-title">AI Triage &amp; Oban Queue</h5>
            <ul class="list-unstyled mb-0">
              <li><strong>Inference Endpoint:</strong> <code>{@stats.ai_base_url}</code></li>
              <li><strong>Chat / Distill / Embed Models:</strong> <code>{@stats.chat_model}</code> · <code>{@stats.distill_model}</code> · <code>{@stats.embedding_model}</code></li>
              <li><strong>Server Default Key:</strong> {if @stats.api_key_present?, do: "Configured", else: "None (users supply own LLM key or set LLM_API_KEY)"}</li>
              <li><strong>Oban Retry Jobs (Pending / Executing):</strong> {@stats.oban_pending} / {@stats.oban_executing}</li>
            </ul>
          </div>
        </div>
      </div>
    </div>
    """
  end

  defp collect_runtime_stats do
    user_sup_counts = DynamicSupervisor.count_children(Cennad.Runtime.UserDynamicSupervisor)

    account_trees =
      Registry.select(Cennad.Runtime.Registry, [
        {{{:account_sup, :_, :_}, :_, :_}, [], [true]}
      ])
      |> length()

    idle_workers =
      Registry.select(Cennad.Runtime.Registry, [
        {{{:imap_idle, :_, :_}, :_, :_}, [], [true]}
      ])
      |> length()

    total_users = Repo.aggregate(User, :count, :id)

    %{rows: oban_rows} =
      Repo.query!(
        "SELECT state::text, COUNT(*) FROM oban_jobs GROUP BY state",
        []
      )

    oban_map = Map.new(oban_rows, fn [st, cnt] -> {st, cnt} end)
    {_mod, resolved_ai} = Cennad.AI.Provider.resolve()
    api_key = Map.get(resolved_ai, :api_key)

    %{
      active_user_trees: Map.get(user_sup_counts, :active, 0),
      active_account_trees: account_trees,
      idle_workers: idle_workers,
      total_users: total_users,
      ai_base_url: Map.get(resolved_ai, :base_url, "https://api.openai.com/v1"),
      chat_model: Map.get(resolved_ai, :chat_model, "gpt-4o-mini"),
      distill_model: Map.get(resolved_ai, :distill_model, "gpt-4o-mini"),
      embedding_model: Map.get(resolved_ai, :embedding_model) || "(none)",
      api_key_present?: is_binary(api_key) and api_key != "",
      oban_pending:
        Map.get(oban_map, "available", 0) + Map.get(oban_map, "retryable", 0) +
          Map.get(oban_map, "scheduled", 0),
      oban_executing: Map.get(oban_map, "executing", 0)
    }
  end
end
