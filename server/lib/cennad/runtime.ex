defmodule Cennad.Runtime do
  @moduledoc """
  Public coordinator for per-user OTP supervision trees (`UserSupervisor` -> `AccountSupervisor`
  -> `ImapIdleWorker` & `ImapCommandWorker` + per-user `Task.Supervisor`).

  All cross-process calls enforce `user_id` ownership so one user's session can never
  route commands to, or read buffers from, another user's IMAP workers.
  """

  require Logger

  alias Cennad.Mail
  alias Cennad.Mail.MailAccount
  alias Cennad.Runtime.{AccountSupervisor, UserSupervisor}

  @registry Cennad.Runtime.Registry
  @user_dyn_sup Cennad.Runtime.UserDynamicSupervisor
  @default_hydrate_items ["UID", "FLAGS", "RFC822.SIZE", "INTERNALDATE", "BODY.PEEK[]"]

  def via(key), do: {:via, Registry, {@registry, key}}

  @spec user_topic(Ecto.UUID.t()) :: String.t()
  def user_topic(user_id) when is_binary(user_id), do: "user:" <> user_id

  @spec ensure_user_started(Ecto.UUID.t()) :: {:ok, pid()} | {:error, term()}
  def ensure_user_started(user_id) when is_binary(user_id) do
    case Registry.lookup(@registry, {:user_sup, user_id}) do
      [{pid, _}] ->
        {:ok, pid}

      [] ->
        case DynamicSupervisor.start_child(@user_dyn_sup, {UserSupervisor, user_id}) do
          {:ok, pid} -> {:ok, pid}
          {:error, {:already_started, pid}} -> {:ok, pid}
          other -> other
        end
    end
  end

  @spec stop_user(Ecto.UUID.t()) :: :ok
  def stop_user(user_id) when is_binary(user_id) do
    case Registry.lookup(@registry, {:user_sup, user_id}) do
      [{pid, _}] ->
        _ = DynamicSupervisor.terminate_child(@user_dyn_sup, pid)
        :ok

      [] ->
        :ok
    end
  end

  @doc """
  Starts (or returns) an isolated `AccountSupervisor` for `MailAccount` (or explicit worker config
  map containing `:user_id` and `:account_id`).
  """
  @spec ensure_account_started(Ecto.UUID.t(), MailAccount.t() | map(), keyword()) ::
          {:ok, pid()} | {:error, term()}
  def ensure_account_started(user_id, account_or_config, extra_opts \\ [])

  def ensure_account_started(user_id, %MailAccount{user_id: owner_id} = account, extra_opts)
      when is_binary(user_id) do
    if user_id != owner_id do
      {:error, :unauthorized_tenant}
    else
      config =
        %{
          user_id: user_id,
          account_id: account.id,
          imap_host: account.imap_host,
          imap_port: account.imap_port,
          username: account.encrypted_credentials["username"],
          password: account.encrypted_credentials["password"],
          initial_uid_validity: account.inbox_uid_validity,
          initial_last_uid: account.inbox_last_uid,
          initial_backfill_status: account.backfill_status,
          on_new_uids: &Cennad.Ingest.process_new_uids/1
        }
        |> Map.merge(Map.new(extra_opts))

      start_account_config(user_id, config)
    end
  end

  def ensure_account_started(user_id, %{user_id: owner_id, account_id: _} = config, extra_opts)
      when is_binary(user_id) do
    if user_id != owner_id do
      {:error, :unauthorized_tenant}
    else
      start_account_config(user_id, Map.merge(config, Map.new(extra_opts)))
    end
  end

  @spec ensure_all_user_accounts_started(Ecto.UUID.t(), keyword()) :: :ok
  def ensure_all_user_accounts_started(user_id, extra_opts \\ []) when is_binary(user_id) do
    for account <- Mail.list_mail_accounts(user_id), account.status == "active" do
      _ = ensure_account_started(user_id, account, extra_opts)
    end

    :ok
  end

  @spec check_all_user_accounts_now(Ecto.UUID.t()) :: :ok
  def check_all_user_accounts_now(user_id) when is_binary(user_id) do
    for account <- Mail.list_mail_accounts(user_id), account.status == "active" do
      case Registry.lookup(@registry, {:imap_idle, user_id, account.id}) do
        [{pid, _}] -> GenServer.cast(pid, :check_now)
        [] -> :ok
      end
    end

    :ok
  end

  @spec boot_all_active_accounts() :: :ok
  def boot_all_active_accounts do
    for uid <- Mail.active_account_user_ids() do
      ensure_all_user_accounts_started(uid)
    end

    if Keyword.get(Application.get_env(:cennad, Oban, []), :testing) != :manual do
      for {uid, acc_id} <- Mail.interrupted_backfill_accounts() do
        _ = Cennad.Workers.BackfillWorker.enqueue_safe(uid, acc_id)
      end
    end

    :ok
  rescue
    err ->
      Logger.warning("Skipping boot_all_active_accounts: #{Exception.message(err)}")
      :ok
  end

  @spec stop_account(Ecto.UUID.t(), Ecto.UUID.t()) :: :ok
  def stop_account(user_id, account_id) when is_binary(user_id) and is_binary(account_id) do
    with [{dyn_pid, _}] <- Registry.lookup(@registry, {:account_dyn_sup, user_id}),
         [{sup_pid, _}] <- Registry.lookup(@registry, {:account_sup, user_id, account_id}) do
      _ = DynamicSupervisor.terminate_child(dyn_pid, sup_pid)
      :ok
    else
      _ -> :ok
    end
  end

  @doc """
  Spawns a crash-scrubbed (`Process.flag(:sensitive, true)`) in-memory task inside
  `user_id`'s dedicated `Task.Supervisor`.
  """
  @spec async_in_user_tree(Ecto.UUID.t(), (-> term())) :: {:ok, pid()} | {:error, term()}
  def async_in_user_tree(user_id, fun) when is_binary(user_id) and is_function(fun, 0) do
    with {:ok, _} <- ensure_user_started(user_id) do
      Task.Supervisor.start_child(via({:user_tasks, user_id}), fn ->
        Process.flag(:sensitive, true)

        try do
          fun.()
        rescue
          exception ->
            Logger.error(
              "Sensitive user task raised #{inspect(exception.__struct__)} for user_id=#{user_id} (payload redacted)"
            )

            :error
        catch
          kind, _reason ->
            Logger.error(
              "Sensitive user task terminated (#{kind}) for user_id=#{user_id} (payload redacted)"
            )

            :error
        end
      end)
    end
  end

  @spec hydrate_messages(
          Ecto.UUID.t(),
          Ecto.UUID.t(),
          String.t(),
          [pos_integer()],
          [String.t()],
          timeout()
        ) :: {:ok, [map()]} | {:error, term()}
  def hydrate_messages(
        user_id,
        account_id,
        mailbox,
        uids,
        items \\ @default_hydrate_items,
        timeout \\ 20_000
      ) do
    call_cmd_worker(user_id, account_id, {:hydrate, user_id, {mailbox, uids, items}}, timeout)
  end

  @spec fetch_part(Ecto.UUID.t(), Ecto.UUID.t(), String.t(), pos_integer(), String.t(), timeout()) ::
          {:ok, binary() | nil} | {:error, term()}
  def fetch_part(user_id, account_id, mailbox, uid, part_spec, timeout \\ 30_000) do
    call_cmd_worker(
      user_id,
      account_id,
      {:fetch_part, user_id, {mailbox, uid, part_spec}},
      timeout
    )
  end

  @spec store_flags(
          Ecto.UUID.t(),
          Ecto.UUID.t(),
          String.t(),
          [pos_integer()],
          :add | :remove | :set,
          [String.t()]
        ) :: {:ok, :ok} | {:error, term()}
  def store_flags(user_id, account_id, mailbox, uids, mode, flags) do
    call_cmd_worker(
      user_id,
      account_id,
      {:store_flags, user_id, {mailbox, uids, mode, flags}},
      15_000
    )
  end

  @spec move_messages(Ecto.UUID.t(), Ecto.UUID.t(), String.t(), [pos_integer()], String.t()) ::
          {:ok, map()} | {:error, term()}
  def move_messages(user_id, account_id, source_mailbox, uids, dest_mailbox) do
    call_cmd_worker(
      user_id,
      account_id,
      {:move_uids, user_id, {source_mailbox, uids, dest_mailbox}},
      15_000
    )
  end

  @spec find_message_by_message_id(
          Ecto.UUID.t(),
          Ecto.UUID.t(),
          [String.t()],
          String.t(),
          timeout()
        ) :: {:ok, map() | nil} | {:error, term()}
  def find_message_by_message_id(
        user_id,
        account_id,
        mailboxes,
        message_id_header,
        timeout \\ 20_000
      ) do
    call_cmd_worker(
      user_id,
      account_id,
      {:find_by_message_id, user_id, {mailboxes, message_id_header}},
      timeout
    )
  end

  @spec expunge_messages(Ecto.UUID.t(), Ecto.UUID.t(), String.t(), [pos_integer()]) ::
          {:ok, :ok} | {:error, term()}
  def expunge_messages(user_id, account_id, mailbox, uids) do
    call_cmd_worker(
      user_id,
      account_id,
      {:expunge_uids, user_id, {mailbox, uids}},
      15_000
    )
  end

  @spec append_message(Ecto.UUID.t(), Ecto.UUID.t(), String.t(), [String.t()], binary()) ::
          :ok | {:ok, map()} | {:error, term()}
  def append_message(user_id, account_id, mailbox, flags, raw_rfc5322) do
    call_cmd_worker(
      user_id,
      account_id,
      {:append, user_id, {mailbox, flags, raw_rfc5322}},
      30_000
    )
  end

  @spec idle_status(Ecto.UUID.t(), Ecto.UUID.t()) :: {:ok, map()} | {:error, term()}
  def idle_status(user_id, account_id) do
    case Registry.lookup(@registry, {:imap_idle, user_id, account_id}) do
      [{pid, _}] -> GenServer.call(pid, {:status, user_id}, 5_000)
      [] -> {:error, :account_not_running}
    end
  end

  defp start_account_config(user_id, %{account_id: account_id} = config) do
    with {:ok, _} <- ensure_user_started(user_id) do
      case Registry.lookup(@registry, {:account_sup, user_id, account_id}) do
        [{pid, _}] ->
          {:ok, pid}

        [] ->
          dyn_sup = via({:account_dyn_sup, user_id})

          case DynamicSupervisor.start_child(dyn_sup, {AccountSupervisor, config}) do
            {:ok, pid} -> {:ok, pid}
            {:error, {:already_started, pid}} -> {:ok, pid}
            other -> other
          end
      end
    end
  end

  defp call_cmd_worker(user_id, account_id, msg, timeout) do
    case Registry.lookup(@registry, {:imap_cmd, user_id, account_id}) do
      [{pid, _}] -> GenServer.call(pid, msg, timeout)
      [] -> {:error, :account_not_running}
    end
  end
end
