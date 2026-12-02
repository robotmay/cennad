defmodule Cennad.Workers.TriageRetryWorker do
  @moduledoc """
  Oban retry worker invoked ONLY when an upstream AI call fails transiently during ingest.

  SECURITY INVARIANT: `args` contains strictly `{user_id, account_id, mailbox, uid, uid_validity}`—
  never message headers, bodies, or attachments. On execution, it re-fetches via `BODY.PEEK[]`
  inside the owning user's OTP supervision tree.
  """
  use Oban.Worker, queue: :triage_retry, max_attempts: 5

  alias Cennad.Ingest

  @allowed_keys ~w(user_id account_id mailbox uid uid_validity)

  @impl Oban.Worker
  def perform(%Oban.Job{args: args}) do
    user_id = Map.fetch!(args, "user_id")
    account_id = Map.fetch!(args, "account_id")
    mailbox = Map.fetch!(args, "mailbox")
    uid = Map.fetch!(args, "uid")
    uid_validity = Map.fetch!(args, "uid_validity")

    event = %{
      user_id: user_id,
      account_id: account_id,
      mailbox: mailbox,
      uid_validity: uid_validity,
      uids: [uid]
    }

    case Ingest.process_new_uids(event, enqueue_retry_on_ai_error: false) do
      {:ok, [%{triage_status: "triaged"} | _]} -> :ok
      {:ok, _} -> {:error, :ai_still_unavailable}
      {:error, reason} -> {:error, reason}
    end
  end

  @spec enqueue_safe(map()) :: {:ok, Oban.Job.t()} | {:error, Ecto.Changeset.t()}
  def enqueue_safe(params) when is_map(params) do
    sanitized =
      params
      |> Enum.reduce(%{}, fn {k, v}, acc ->
        sk = to_string(k)
        if sk in @allowed_keys, do: Map.put(acc, sk, v), else: acc
      end)

    sanitized
    |> new()
    |> Oban.insert()
  end
end
