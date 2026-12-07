defmodule Cennad.Workers.ImapExpungeWorker do
  @moduledoc """
  Durable Oban worker (`queue: :maintenance`, `max_attempts: 8`) ensuring Trash (`Bin`)
  empties and permanent deletes (`delete_permanent`) are verified expunged on upstream IMAP.

  Supports three modes:
  - `"empty_trash"` — selects the account's Trash mailbox, expunges all non-protected UIDs,
    verifies removal in-session, and schedules a follow-up `"verify_expunged"` check.
  - `"expunge_uids"` — verifies and expunges specific UIDs (plus any soft-deleted Trash UIDs
    when `include_soft_deleted_trash` is enabled) and schedules a follow-up check.
  - `"verify_expunged"` — runs ~60s later on a fresh IMAP connection to catch provider
    replication lag or in-flight `-> Trash` moves, re-expunging only targeted or previously
    soft-deleted UIDs without touching active (`deleted_at IS NULL`) or unrelated emails.

  SECURITY INVARIANT: `args` contains strictly UUIDs, mode, mailbox name, integer UIDs,
  `uid_validity`, and booleans—never IMAP credentials, headers, subjects, or message bodies.
  """
  use Oban.Worker, queue: :maintenance, max_attempts: 8

  require Logger

  alias Cennad.{Ingest, Mail}

  @default_verify_delay_seconds 60
  @uid_chunk_size 500

  @doc """
  Dispatches a verified Trash empty for a single account. When running under synchronous
  test mode (`Oban` in `:manual` mode and `:sync_background_mutations` enabled), attempts
  the IMAP empty inline first and enqueues an Oban retry job if it fails.
  """
  @spec dispatch_empty_trash(Ecto.UUID.t(), Ecto.UUID.t(), keyword()) :: :ok
  def dispatch_empty_trash(user_id, account_id, opts \\ [])
      when is_binary(user_id) and is_binary(account_id) do
    had_local_trash? = Keyword.get(opts, :had_local_trash, false)

    if inline_dispatch_enabled?() do
      case perform_empty_trash(user_id, account_id, true, had_local_trash?) do
        :ok ->
          :ok

        {:error, _reason} ->
          _ = enqueue_empty_trash(user_id, account_id, had_local_trash: had_local_trash?)
          :ok
      end
    else
      _ = enqueue_empty_trash(user_id, account_id, had_local_trash: had_local_trash?)
      :ok
    end
  end

  @doc """
  Dispatches a verified UID expunge for `mailbox` on a single account.
  """
  @spec dispatch_expunge_uids(
          Ecto.UUID.t(),
          Ecto.UUID.t(),
          String.t(),
          [pos_integer()],
          keyword()
        ) ::
          :ok
  def dispatch_expunge_uids(user_id, account_id, mailbox, uids, opts \\ [])
      when is_binary(user_id) and is_binary(account_id) and is_binary(mailbox) and is_list(uids) do
    clean_uids = clean_uids(uids)

    if clean_uids == [] do
      :ok
    else
      uid_validity = normalize_positive_int(Keyword.get(opts, :uid_validity))
      include_soft_deleted_trash? = Keyword.get(opts, :include_soft_deleted_trash, false)

      if inline_dispatch_enabled?() do
        case perform_expunge_uids(
               user_id,
               account_id,
               mailbox,
               clean_uids,
               uid_validity,
               true,
               include_soft_deleted_trash?
             ) do
          :ok ->
            :ok

          {:error, _reason} ->
            _ = enqueue_expunge_uids(user_id, account_id, mailbox, clean_uids, opts)
            :ok
        end
      else
        _ = enqueue_expunge_uids(user_id, account_id, mailbox, clean_uids, opts)
        :ok
      end
    end
  end

  @spec enqueue_empty_trash(Ecto.UUID.t(), Ecto.UUID.t(), keyword()) ::
          {:ok, Oban.Job.t()} | {:error, Ecto.Changeset.t()}
  def enqueue_empty_trash(user_id, account_id, opts \\ [])
      when is_binary(user_id) and is_binary(account_id) do
    %{
      "user_id" => user_id,
      "account_id" => account_id,
      "mode" => "empty_trash",
      "schedule_verify" => Keyword.get(opts, :schedule_verify, true),
      "had_local_trash" => Keyword.get(opts, :had_local_trash, false)
    }
    |> new(
      unique: [
        period: 120,
        keys: [:user_id, :account_id, :mode],
        states: [:available, :scheduled, :retryable]
      ]
    )
    |> Oban.insert()
  end

  @spec enqueue_expunge_uids(Ecto.UUID.t(), Ecto.UUID.t(), String.t(), [pos_integer()], keyword()) ::
          :ok | {:error, term()}
  def enqueue_expunge_uids(user_id, account_id, mailbox, uids, opts \\ [])
      when is_binary(user_id) and is_binary(account_id) and is_binary(mailbox) and is_list(uids) do
    clean = clean_uids(uids)

    if clean == [] do
      :ok
    else
      uid_validity = normalize_positive_int(Keyword.get(opts, :uid_validity))
      schedule_verify? = Keyword.get(opts, :schedule_verify, true)
      include_soft_deleted_trash? = Keyword.get(opts, :include_soft_deleted_trash, false)

      Enum.reduce_while(Enum.chunk_every(clean, @uid_chunk_size), :ok, fn chunk, :ok ->
        args = %{
          "user_id" => user_id,
          "account_id" => account_id,
          "mode" => "expunge_uids",
          "mailbox" => mailbox,
          "uids" => chunk,
          "uid_validity" => uid_validity,
          "schedule_verify" => schedule_verify?,
          "include_soft_deleted_trash" => include_soft_deleted_trash?
        }

        case args
             |> new(
               unique: [
                 period: 120,
                 keys: [:user_id, :account_id, :mode, :mailbox, :uids],
                 states: [:available, :scheduled, :retryable]
               ]
             )
             |> Oban.insert() do
          {:ok, _job} -> {:cont, :ok}
          {:error, reason} -> {:halt, {:error, reason}}
        end
      end)
    end
  end

  @spec enqueue_verify_expunged(
          Ecto.UUID.t(),
          Ecto.UUID.t(),
          String.t(),
          [pos_integer()],
          keyword()
        ) :: :ok | {:error, term()}
  def enqueue_verify_expunged(user_id, account_id, mailbox, uids, opts \\ [])
      when is_binary(user_id) and is_binary(account_id) and is_binary(mailbox) and is_list(uids) do
    delay =
      Application.get_env(
        :cennad,
        :imap_expunge_verify_delay_seconds,
        @default_verify_delay_seconds
      )

    uid_validity = normalize_positive_int(Keyword.get(opts, :uid_validity))
    include_soft_deleted_trash? = Keyword.get(opts, :include_soft_deleted_trash, false)
    clean = clean_uids(uids)

    uid_chunks =
      cond do
        clean != [] -> Enum.chunk_every(clean, @uid_chunk_size)
        include_soft_deleted_trash? -> [[]]
        true -> []
      end

    Enum.reduce_while(uid_chunks, :ok, fn chunk, :ok ->
      args = %{
        "user_id" => user_id,
        "account_id" => account_id,
        "mode" => "verify_expunged",
        "mailbox" => mailbox,
        "uids" => chunk,
        "uid_validity" => uid_validity,
        "schedule_verify" => false,
        "include_soft_deleted_trash" => include_soft_deleted_trash?
      }

      case args
           |> new(
             schedule_in: delay,
             unique: [
               period: 300,
               keys: [:user_id, :account_id, :mode, :mailbox, :uids, :uid_validity],
               states: [:available, :scheduled, :retryable]
             ]
           )
           |> Oban.insert() do
        {:ok, _job} -> {:cont, :ok}
        {:error, reason} -> {:halt, {:error, reason}}
      end
    end)
  end

  @impl Oban.Worker
  def perform(%Oban.Job{args: %{"mode" => "empty_trash"} = args}) do
    user_id = Map.fetch!(args, "user_id")
    account_id = Map.fetch!(args, "account_id")
    schedule_verify? = Map.get(args, "schedule_verify", true)
    had_local_trash? = Map.get(args, "had_local_trash", false)

    perform_empty_trash(user_id, account_id, schedule_verify?, had_local_trash?)
  end

  def perform(%Oban.Job{args: %{"mode" => "expunge_uids"} = args}) do
    user_id = Map.fetch!(args, "user_id")
    account_id = Map.fetch!(args, "account_id")
    mailbox = Map.fetch!(args, "mailbox")
    uids = clean_uids(Map.get(args, "uids", []))
    uid_validity = normalize_positive_int(Map.get(args, "uid_validity"))
    schedule_verify? = Map.get(args, "schedule_verify", true)
    include_soft_deleted_trash? = Map.get(args, "include_soft_deleted_trash", false)

    perform_expunge_uids(
      user_id,
      account_id,
      mailbox,
      uids,
      uid_validity,
      schedule_verify?,
      include_soft_deleted_trash?
    )
  end

  def perform(%Oban.Job{args: %{"mode" => "verify_expunged"} = args}) do
    user_id = Map.fetch!(args, "user_id")
    account_id = Map.fetch!(args, "account_id")
    mailbox = Map.fetch!(args, "mailbox")
    uids = clean_uids(Map.get(args, "uids", []))
    uid_validity = normalize_positive_int(Map.get(args, "uid_validity"))
    include_soft_deleted_trash? = Map.get(args, "include_soft_deleted_trash", false)

    case Mail.get_mail_account(user_id, account_id) do
      %Mail.MailAccount{status: "active"} = account ->
        case Ingest.expunge_account_uids_verified(
               user_id,
               account,
               mailbox,
               uids,
               uid_validity: uid_validity,
               include_soft_deleted_trash: include_soft_deleted_trash?
             ) do
          {:ok, %{expunged_uids: []}} ->
            :ok

          {:ok, %{expunged_uids: re_expunged}} ->
            Logger.warning(
              "ImapExpungeWorker verification caught and re-expunged count=#{length(re_expunged)} account_id=#{account_id} mailbox=#{mailbox}"
            )

            :ok

          {:error, reason} ->
            Logger.warning(
              "ImapExpungeWorker verification failed account_id=#{account_id} mailbox=#{mailbox} reason=#{inspect(reason)}"
            )

            {:error, reason}
        end

      _ ->
        :ok
    end
  end

  # Execution helpers

  defp perform_empty_trash(user_id, account_id, schedule_verify?, had_local_trash?) do
    case Mail.get_mail_account(user_id, account_id) do
      %Mail.MailAccount{status: "active"} = account ->
        case Ingest.empty_account_trash_verified(user_id, account) do
          {:ok, %{mailbox: mb, uid_validity: uv, expunged_uids: expunged}} ->
            if schedule_verify? and (expunged != [] or had_local_trash?) do
              _ =
                enqueue_verify_expunged(user_id, account_id, mb, expunged,
                  uid_validity: uv,
                  include_soft_deleted_trash: true
                )
            end

            :ok

          {:error, reason} ->
            Logger.warning(
              "ImapExpungeWorker empty_trash failed account_id=#{account_id} reason=#{inspect(reason)}"
            )

            {:error, reason}
        end

      _ ->
        :ok
    end
  end

  defp perform_expunge_uids(
         user_id,
         account_id,
         mailbox,
         uids,
         uid_validity,
         schedule_verify?,
         include_soft_deleted_trash?
       ) do
    case Mail.get_mail_account(user_id, account_id) do
      %Mail.MailAccount{status: "active"} = account ->
        case Ingest.expunge_account_uids_verified(
               user_id,
               account,
               mailbox,
               uids,
               uid_validity: uid_validity,
               include_soft_deleted_trash: include_soft_deleted_trash?
             ) do
          {:ok, %{mailbox: mb, uid_validity: uv, expunged_uids: expunged}} ->
            if schedule_verify? and
                 (expunged != [] or (include_soft_deleted_trash? and is_nil(uid_validity))) do
              _ =
                enqueue_verify_expunged(user_id, account_id, mb, expunged,
                  uid_validity: uv,
                  include_soft_deleted_trash: include_soft_deleted_trash?
                )
            end

            :ok

          {:error, reason} ->
            Logger.warning(
              "ImapExpungeWorker expunge_uids failed account_id=#{account_id} mailbox=#{mailbox} reason=#{inspect(reason)}"
            )

            {:error, reason}
        end

      _ ->
        :ok
    end
  end

  defp inline_dispatch_enabled? do
    Keyword.get(Application.get_env(:cennad, Oban, []), :testing) == :manual and
      Application.get_env(:cennad, :sync_background_mutations, false)
  end

  defp clean_uids(uids) when is_list(uids) do
    uids
    |> Enum.filter(&(is_integer(&1) and &1 > 0))
    |> Enum.uniq()
    |> Enum.sort()
  end

  defp clean_uids(_), do: []

  defp normalize_positive_int(val) when is_integer(val) and val > 0, do: val
  defp normalize_positive_int(_), do: nil
end
