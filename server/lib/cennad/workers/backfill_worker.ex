defmodule Cennad.Workers.BackfillWorker do
  @moduledoc """
  Resumable Oban worker for dedicated historical mailbox backfills (`queue: :backfill`).

  SECURITY INVARIANT: `args` contains strictly `{user_id, account_id}` UUIDs—never
  IMAP passwords, message headers, bodies, or attachments. Because `Ingest` skips UIDs
  already persisted in PostgreSQL, server restarts or transient IMAP drops resume cleanly
  from the exact remaining UIDs.
  """
  use Oban.Worker,
    queue: :backfill,
    max_attempts: 5,
    unique: [
      period: 3_600,
      keys: [:user_id, :account_id],
      states: [:available, :scheduled, :executing, :retryable]
    ]

  alias Cennad.{Ingest, Mail}

  @impl Oban.Worker
  def perform(%Oban.Job{args: %{"user_id" => user_id, "account_id" => account_id}}) do
    case Mail.get_mail_account(user_id, account_id) do
      %Mail.MailAccount{status: "active"} = account ->
        case Ingest.run_full_backfill_sync(user_id, account) do
          :ok -> :ok
          _ -> {:error, :backfill_interrupted}
        end

      _ ->
        :ok
    end
  end

  @spec enqueue_safe(Ecto.UUID.t(), Ecto.UUID.t()) ::
          {:ok, Oban.Job.t()} | {:error, Ecto.Changeset.t()}
  def enqueue_safe(user_id, account_id) when is_binary(user_id) and is_binary(account_id) do
    %{"user_id" => user_id, "account_id" => account_id}
    |> new()
    |> Oban.insert()
  end
end
