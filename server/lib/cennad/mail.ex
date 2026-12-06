defmodule Cennad.Mail do
  @moduledoc """
  Tenant-isolated operations for IMAP mail accounts, structured/custom categories,
  message metadata delta sync, trusted contacts, and vector few-shot triage memory.
  All tenant reads and mutations execute inside `Repo.with_tenant/2` so PostgreSQL
  Row-Level Security (`cennad_tenant`) is enforced consistently alongside Ecto guards.
  """
  import Ecto.Query

  alias Cennad.Accounts
  alias Cennad.Mail.{Category, ComposeDraft, MailAccount, Message}
  alias Cennad.Privacy.{BlockingRule, TrackerDetection}
  alias Cennad.Repo
  alias Cennad.Triage.{DeviceContactDigest, TriageExample, TriagePlaybook, TrustedContact}
  alias Cennad.Vault

  @spec list_mail_accounts(Ecto.UUID.t()) :: [MailAccount.t()]
  def list_mail_accounts(user_id) do
    with_tenant_value!(user_id, fn ->
      MailAccount
      |> order_by([a], asc: a.inserted_at)
      |> Repo.all(user_id: user_id)
    end)
  end

  @spec get_mail_account(Ecto.UUID.t(), Ecto.UUID.t()) :: MailAccount.t() | nil
  def get_mail_account(user_id, account_id) do
    with_tenant_value!(user_id, fn ->
      Repo.get(MailAccount, account_id, user_id: user_id)
    end)
  end

  @spec create_mail_account(Ecto.UUID.t(), map()) ::
          {:ok, MailAccount.t()} | {:error, Ecto.Changeset.t()}
  def create_mail_account(user_id, attrs) when is_map(attrs) do
    Repo.with_tenant(user_id, fn ->
      case %MailAccount{}
           |> MailAccount.changeset(Map.put(attrs, :user_id, user_id))
           |> Repo.insert(user_id: user_id) do
        {:ok, acc} -> acc
        {:error, cs} -> Repo.rollback(cs)
      end
    end)
  end

  @spec update_mail_account(Ecto.UUID.t(), Ecto.UUID.t(), map()) ::
          {:ok, MailAccount.t()} | {:error, :not_found | Ecto.Changeset.t()}
  def update_mail_account(user_id, account_id, attrs) when is_map(attrs) do
    Repo.with_tenant(user_id, fn ->
      case Repo.get(MailAccount, account_id, user_id: user_id) do
        %MailAccount{} = acc ->
          case acc |> MailAccount.changeset(attrs) |> Repo.update(user_id: user_id) do
            {:ok, updated} -> updated
            {:error, cs} -> Repo.rollback(cs)
          end

        nil ->
          Repo.rollback(:not_found)
      end
    end)
  end

  @spec delete_mail_account(Ecto.UUID.t(), Ecto.UUID.t()) :: :ok | {:error, :not_found}
  def delete_mail_account(user_id, account_id) do
    case Repo.with_tenant(user_id, fn ->
           case Repo.get(MailAccount, account_id, user_id: user_id) do
             %MailAccount{} = acc ->
               Repo.delete!(acc, user_id: user_id)
               :ok

             nil ->
               Repo.rollback(:not_found)
           end
         end) do
      {:ok, :ok} -> :ok
      {:error, reason} -> {:error, reason}
    end
  end

  @spec set_mail_account_status(Ecto.UUID.t(), Ecto.UUID.t(), String.t(), String.t() | nil) ::
          {:ok, MailAccount.t()} | {:error, term()}
  def set_mail_account_status(user_id, account_id, status, last_error \\ nil) do
    update_mail_account(user_id, account_id, %{status: status, last_error: last_error})
  end

  @spec set_account_backfill_state(Ecto.UUID.t(), Ecto.UUID.t(), String.t(), non_neg_integer()) ::
          {:ok, MailAccount.t()} | {:error, term()}
  def set_account_backfill_state(user_id, account_id, backfill_status, pending_count \\ 0) do
    case update_mail_account(user_id, account_id, %{
           backfill_status: backfill_status,
           backfill_pending_count: max(pending_count, 0)
         }) do
      {:ok, updated} = ok ->
        broadcast_account_state(user_id, updated)
        ok

      err ->
        err
    end
  end

  @spec account_backfill_status(Ecto.UUID.t(), Ecto.UUID.t()) :: String.t() | nil
  def account_backfill_status(user_id, account_id)
      when is_binary(user_id) and is_binary(account_id) do
    with_tenant_value!(user_id, fn ->
      from(ma in MailAccount,
        where: ma.id == ^account_id,
        select: ma.backfill_status
      )
      |> Repo.one(user_id: user_id)
    end)
  end

  @spec get_message(Ecto.UUID.t(), Ecto.UUID.t()) :: Message.t() | nil
  def get_message(user_id, message_id) when is_binary(user_id) and is_binary(message_id) do
    with_tenant_value!(user_id, fn ->
      Repo.get(Message, message_id, user_id: user_id)
    end)
  end

  @spec list_messages_by_ids(Ecto.UUID.t(), [Ecto.UUID.t()]) :: [Message.t()]
  def list_messages_by_ids(user_id, []), do: if(is_binary(user_id), do: [], else: [])

  def list_messages_by_ids(user_id, message_ids)
      when is_binary(user_id) and is_list(message_ids) do
    with_tenant_value!(user_id, fn ->
      from(m in Message, where: m.id in ^message_ids)
      |> Repo.all(user_id: user_id)
    end)
  end

  @spec get_message_by_uid(Ecto.UUID.t(), Ecto.UUID.t(), String.t(), non_neg_integer()) ::
          Message.t() | nil
  def get_message_by_uid(user_id, account_id, mailbox, uid)
      when is_binary(user_id) and is_binary(account_id) and is_binary(mailbox) and
             is_integer(uid) do
    with_tenant_value!(user_id, fn ->
      from(m in Message,
        where:
          m.account_id == ^account_id and m.mailbox == ^mailbox and m.uid == ^uid and
            is_nil(m.deleted_at),
        limit: 1
      )
      |> Repo.one(user_id: user_id)
    end)
  end

  @spec list_recent_mailbox_messages(
          Ecto.UUID.t(),
          Ecto.UUID.t(),
          String.t(),
          non_neg_integer() | nil,
          pos_integer()
        ) :: [Message.t()]
  def list_recent_mailbox_messages(user_id, account_id, mailbox, days \\ 14, limit \\ 200)
      when is_binary(user_id) and is_binary(account_id) and is_binary(mailbox) do
    with_tenant_value!(user_id, fn ->
      base =
        from(m in Message,
          where:
            m.account_id == ^account_id and m.mailbox == ^mailbox and m.uid > 0 and
              is_nil(m.deleted_at),
          order_by: [desc: m.uid],
          limit: ^limit
        )

      scoped =
        if is_integer(days) and days > 0 do
          cutoff = DateTime.add(DateTime.utc_now(), -days * 86_400, :second)
          from(m in base, where: m.internal_date >= ^cutoff)
        else
          base
        end

      Repo.all(scoped, user_id: user_id)
    end)
  end

  @spec list_requeue_candidates(Ecto.UUID.t(), boolean()) :: [Message.t()]
  def list_requeue_candidates(user_id, all_non_manual?) when is_binary(user_id) do
    seven_days_ago = DateTime.add(DateTime.utc_now(), -7 * 86_400, :second)

    with_tenant_value!(user_id, fn ->
      base_query =
        from(m in Message,
          where:
            m.mailbox == "INBOX" and is_nil(m.deleted_at) and
              m.triage_status != "manual",
          order_by: [desc: m.internal_date, desc: m.uid],
          limit: 2_000
        )

      query =
        if all_non_manual? do
          base_query
        else
          from(m in base_query,
            where:
              m.triage_status in [
                "skipped_age_cap",
                "pending",
                "search_discovered",
                "awaiting_device_ai"
              ] or
                m.ai_model in [
                  "backfill_cap",
                  "local_heuristics",
                  "pending_on_device",
                  "unconfigured"
                ] or
                (m.ai_model == "apple_foundation_models" and m.priority == "urgent") or
                (m.priority == "urgent" and m.internal_date < ^seven_days_ago) or
                is_nil(m.ai_model)
          )
        end

      Repo.all(query, user_id: user_id)
    end)
  end

  @spec list_device_quarantine_rescue_candidates(Ecto.UUID.t()) :: [Message.t()]
  def list_device_quarantine_rescue_candidates(user_id) when is_binary(user_id) do
    junk_boxes =
      (["Junk" | Enum.map(list_mail_accounts(user_id), &(&1.junk_mailbox || "Junk"))]
       |> Enum.uniq())

    quarantine_cat_id =
      Enum.find_value(list_categories(user_id), fn c ->
        if c.slug == "quarantine", do: c.id, else: nil
      end)

    with_tenant_value!(user_id, fn ->
      base =
        from(m in Message,
          where:
            is_nil(m.deleted_at) and
              m.triage_status != "manual" and
              m.ai_model == "apple_foundation_models",
          order_by: [desc: m.internal_date, desc: m.uid],
          limit: 5_000
        )

      scoped =
        if is_binary(quarantine_cat_id) do
          from(m in base, where: m.mailbox in ^junk_boxes or m.category_id == ^quarantine_cat_id)
        else
          from(m in base, where: m.mailbox in ^junk_boxes)
        end

      Repo.all(scoped, user_id: user_id)
    end)
  end

  @spec mark_message_awaiting_device_ai(Ecto.UUID.t(), Ecto.UUID.t()) ::
          {:ok, Message.t()} | {:error, term()}
  def mark_message_awaiting_device_ai(user_id, message_id)
      when is_binary(user_id) and is_binary(message_id) do
    result =
      Repo.with_tenant(user_id, fn ->
        case Repo.get(Message, message_id, user_id: user_id) do
          %Message{} = msg ->
            seq = Accounts.next_sync_seq!(user_id)

            case msg
                 |> Message.changeset(%{
                   triage_status: "awaiting_device_ai",
                   ai_model: "pending_on_device",
                   ai_reasoning_encrypted:
                     "Historical message queued for on-device Apple Intelligence classification",
                   sync_seq: seq
                 })
                 |> Repo.update(user_id: user_id) do
              {:ok, updated} -> updated
              {:error, cs} -> Repo.rollback(cs)
            end

          nil ->
            Repo.rollback(:not_found)
        end
      end)

    case result do
      {:ok, %Message{} = updated} ->
        Phoenix.PubSub.broadcast(
          Cennad.PubSub,
          Cennad.Runtime.user_topic(user_id),
          {:sync_required, %{user_id: user_id, reason: "device_ai_queued"}}
        )

        {:ok, updated}

      err ->
        err
    end
  end

  @spec record_inbox_cursor(
          Ecto.UUID.t(),
          Ecto.UUID.t(),
          non_neg_integer(),
          non_neg_integer(),
          map()
        ) ::
          {:ok, MailAccount.t()} | {:error, term()}
  def record_inbox_cursor(user_id, account_id, uid_validity, last_uid, extra_attrs \\ %{}) do
    attrs =
      %{
        inbox_uid_validity: uid_validity,
        inbox_last_uid: last_uid,
        status: "active",
        last_error: nil
      }
      |> Map.merge(extra_attrs)

    case update_mail_account(user_id, account_id, attrs) do
      {:ok, updated} = ok ->
        if extra_attrs != %{} do
          broadcast_account_state(user_id, updated)
        end

        ok

      err ->
        err
    end
  end

  defp broadcast_account_state(user_id, %MailAccount{} = acc) do
    Phoenix.PubSub.broadcast(
      Cennad.PubSub,
      Cennad.Runtime.user_topic(user_id),
      {:account_status_changed,
       %{
         user_id: user_id,
         account_id: acc.id,
         status: acc.status,
         last_error: acc.last_error,
         backfill_status: acc.backfill_status,
         backfill_pending_count: acc.backfill_pending_count
       }}
    )
  end

  @spec list_categories(Ecto.UUID.t()) :: [Category.t()]
  def list_categories(user_id) do
    with_tenant_value!(user_id, fn ->
      Category
      |> order_by([c], asc: c.sort_order, asc: c.name)
      |> Repo.all(user_id: user_id)
    end)
  end

  @spec get_category_by_slug(Ecto.UUID.t(), String.t()) :: Category.t() | nil
  def get_category_by_slug(user_id, slug) when is_binary(slug) do
    with_tenant_value!(user_id, fn ->
      Category
      |> where([c], c.slug == ^slug)
      |> Repo.one(user_id: user_id)
    end)
  end

  @spec create_category(Ecto.UUID.t(), map()) ::
          {:ok, Category.t()} | {:error, Ecto.Changeset.t()}
  def create_category(user_id, attrs) when is_map(attrs) do
    Repo.with_tenant(user_id, fn ->
      case %Category{}
           |> Category.changeset(attrs |> Map.put(:user_id, user_id) |> Map.put(:is_system, false))
           |> Repo.insert(user_id: user_id) do
        {:ok, cat} -> cat
        {:error, cs} -> Repo.rollback(cs)
      end
    end)
  end

  @spec update_category(Ecto.UUID.t(), Ecto.UUID.t(), map()) ::
          {:ok, Category.t()} | {:error, :not_found | Ecto.Changeset.t()}
  def update_category(user_id, category_id, attrs) when is_map(attrs) do
    Repo.with_tenant(user_id, fn ->
      case Repo.get(Category, category_id, user_id: user_id) do
        %Category{} = cat ->
          allowed = Map.drop(attrs, [:slug, "slug", :is_system, "is_system", :user_id, "user_id"])

          case cat |> Category.changeset(allowed) |> Repo.update(user_id: user_id) do
            {:ok, updated} -> updated
            {:error, cs} -> Repo.rollback(cs)
          end

        nil ->
          Repo.rollback(:not_found)
      end
    end)
  end

  @spec delete_category(Ecto.UUID.t(), Ecto.UUID.t()) ::
          :ok | {:error, :not_found | :system_category}
  def delete_category(user_id, category_id) do
    case Repo.with_tenant(user_id, fn ->
           case Repo.get(Category, category_id, user_id: user_id) do
             %Category{is_system: true} ->
               Repo.rollback(:system_category)

             %Category{} = cat ->
               fallback =
                 Category
                 |> where([c], c.slug == "personal")
                 |> Repo.one(user_id: user_id)

               affected_msgs =
                 from(m in Message, where: m.category_id == ^cat.id and is_nil(m.deleted_at))
                 |> Repo.all(user_id: user_id)

               for msg <- affected_msgs do
                 seq = Accounts.next_sync_seq!(user_id)

                 msg
                 |> Message.changeset(%{
                   category_id: fallback && fallback.id,
                   sync_seq: seq
                 })
                 |> Repo.update!(user_id: user_id)
               end

               Repo.delete!(cat, user_id: user_id)
               length(affected_msgs)

             nil ->
               Repo.rollback(:not_found)
           end
         end) do
      {:ok, _reassigned_count} -> :ok
      {:error, reason} -> {:error, reason}
    end
  end

  @doc """
  Upserts message envelope + triage metadata (never body content) and stamps a new
  per-user `sync_seq` so connected devices pick up the delta immediately.
  """
  @spec upsert_message_metadata(Ecto.UUID.t(), map()) ::
          {:ok, Message.t()} | {:error, Ecto.Changeset.t()}
  def upsert_message_metadata(user_id, attrs) when is_map(attrs) do
    Repo.with_tenant(user_id, fn ->
      seq = Accounts.next_sync_seq!(user_id)

      full_attrs =
        attrs
        |> Map.drop([:body, :raw_body, :html, :text, "body", "raw_body", "html", "text"])
        |> Map.put(:user_id, user_id)
        |> Map.put(:sync_seq, seq)

      existing =
        from(m in Message,
          where:
            m.account_id == ^fetch_attr!(full_attrs, :account_id) and
              m.mailbox == ^fetch_attr!(full_attrs, :mailbox) and
              m.uid_validity == ^fetch_attr!(full_attrs, :uid_validity) and
              m.uid == ^fetch_attr!(full_attrs, :uid)
        )
        |> Repo.one(user_id: user_id)

      target = existing || %Message{}

      case target |> Message.changeset(full_attrs) |> Repo.insert_or_update(user_id: user_id) do
        {:ok, msg} -> msg
        {:error, cs} -> Repo.rollback(cs)
      end
    end)
  end

  @doc """
  Atomically updates an existing `Message` row by primary key ID inside `Repo.with_tenant/2`,
  bumping `sync_seq` without risking duplicate-row inserts during concurrent UID repairs.
  """
  @spec update_message_by_id(Ecto.UUID.t(), Ecto.UUID.t(), map()) ::
          {:ok, Message.t()} | {:error, :not_found | Ecto.Changeset.t()}
  def update_message_by_id(user_id, message_id, attrs)
      when is_binary(user_id) and is_binary(message_id) and is_map(attrs) do
    Repo.with_tenant(user_id, fn ->
      case Repo.get(Message, message_id, user_id: user_id) do
        %Message{} = msg ->
          seq = Accounts.next_sync_seq!(user_id)
          safe_attrs = Map.put(attrs, :sync_seq, seq)

          case msg |> Message.changeset(safe_attrs) |> Repo.update(user_id: user_id) do
            {:ok, updated} -> updated
            {:error, cs} -> Repo.rollback(cs)
          end

        nil ->
          Repo.rollback(:not_found)
      end
    end)
  end

  @spec list_changes_since(Ecto.UUID.t(), non_neg_integer(), keyword()) :: [Message.t()]
  def list_changes_since(user_id, since_seq, opts \\ []) when is_integer(since_seq) do
    limit = Keyword.get(opts, :limit, 250)

    with_tenant_value!(user_id, fn ->
      from(m in Message,
        where: m.sync_seq > ^since_seq,
        order_by: [asc: m.sync_seq],
        limit: ^limit
      )
      |> Repo.all(user_id: user_id)
    end)
  end

  @doc """
  Fetches a bounded initial window of newest non-deleted messages for a fresh client sync
  without forcing mobile or desktop clients to pull 100k historical rows upfront.
  """
  @spec list_initial_window(Ecto.UUID.t(), keyword()) :: {[Message.t()], boolean()}
  def list_initial_window(user_id, opts \\ []) when is_binary(user_id) do
    limit = opts |> Keyword.get(:limit, 500) |> max(1) |> min(5_000)
    window_days = Keyword.get(opts, :window_days)

    with_tenant_value!(user_id, fn ->
      base =
        from(m in Message,
          where: is_nil(m.deleted_at),
          order_by: [desc: m.internal_date, desc: m.sync_seq]
        )

      scoped =
        if is_integer(window_days) and window_days > 0 do
          cutoff = DateTime.add(DateTime.utc_now(), -window_days * 86_400, :second)
          from(m in base, where: m.internal_date >= ^cutoff)
        else
          base
        end

      rows = scoped |> limit(^(limit + 1)) |> Repo.all(user_id: user_id)

      rows =
        if rows == [] and is_integer(window_days) and window_days > 0 do
          fallback_limit = min(limit, 50)
          base |> limit(^(fallback_limit + 1)) |> Repo.all(user_id: user_id)
        else
          rows
        end

      {Enum.take(rows, limit), length(rows) > limit}
    end)
  end

  @doc """
  Pages older non-deleted messages before `before_dt` on demand when a user scrolls past
  their local cache window.
  """
  @spec list_older_messages(Ecto.UUID.t(), DateTime.t(), keyword()) :: {[Message.t()], boolean()}
  def list_older_messages(user_id, %DateTime{} = before_dt, opts \\ [])
      when is_binary(user_id) do
    limit = opts |> Keyword.get(:limit, 100) |> max(1) |> min(250)
    mailbox = Keyword.get(opts, :mailbox)
    category_id = Keyword.get(opts, :category_id)

    with_tenant_value!(user_id, fn ->
      query =
        from(m in Message,
          where: is_nil(m.deleted_at) and m.internal_date < ^before_dt,
          order_by: [desc: m.internal_date, desc: m.sync_seq],
          limit: ^(limit + 1)
        )

      query =
        if is_binary(mailbox) and mailbox != "" do
          from(m in query, where: m.mailbox == ^mailbox)
        else
          query
        end

      query =
        if is_binary(category_id) and category_id != "" do
          from(m in query, where: m.category_id == ^category_id)
        else
          query
        end

      rows = Repo.all(query, user_id: user_id)
      {Enum.take(rows, limit), length(rows) > limit}
    end)
  end

  @spec known_inbox_uids(Ecto.UUID.t(), Ecto.UUID.t()) :: MapSet.t(non_neg_integer())
  def known_inbox_uids(user_id, account_id) when is_binary(user_id) and is_binary(account_id) do
    with_tenant_value!(user_id, fn ->
      from(m in Message,
        where: m.account_id == ^account_id and m.mailbox == "INBOX" and is_nil(m.deleted_at),
        select: m.uid
      )
      |> Repo.all(user_id: user_id)
      |> MapSet.new()
    end)
  end

  @spec known_inbox_uids_in(Ecto.UUID.t(), Ecto.UUID.t(), [integer()]) :: MapSet.t(integer())
  def known_inbox_uids_in(_user_id, _account_id, []), do: MapSet.new()

  def known_inbox_uids_in(user_id, account_id, uids)
      when is_binary(user_id) and is_binary(account_id) and is_list(uids) do
    with_tenant_value!(user_id, fn ->
      junk_mailbox =
        case Repo.get(MailAccount, account_id, user_id: user_id) do
          %MailAccount{junk_mailbox: j} when is_binary(j) and j != "" -> j
          _ -> "Junk"
        end

      from(m in Message,
        where:
          m.account_id == ^account_id and m.uid in ^uids and is_nil(m.deleted_at) and
            m.mailbox in ["INBOX", ^junk_mailbox],
        select: m.uid
      )
      |> Repo.all(user_id: user_id)
      |> MapSet.new()
    end)
  end

  @spec active_account_user_ids() :: [Ecto.UUID.t()]
  def active_account_user_ids do
    from(ma in MailAccount,
      where: ma.status == "active",
      distinct: true,
      select: ma.user_id
    )
    |> Repo.all(skip_tenant_check: true)
  end

  @spec interrupted_backfill_accounts() :: [{Ecto.UUID.t(), Ecto.UUID.t()}]
  def interrupted_backfill_accounts do
    from(ma in MailAccount,
      where: ma.status == "active" and ma.backfill_status == "running",
      select: {ma.user_id, ma.id}
    )
    |> Repo.all(skip_tenant_check: true)
  end

  @spec trust_contact(Ecto.UUID.t(), String.t(), String.t()) ::
          {:ok, TrustedContact.t()} | {:error, Ecto.Changeset.t()}
  def trust_contact(user_id, email, source \\ "sent") when is_binary(email) do
    now = DateTime.utc_now()
    scoped_hash = Vault.tenant_blind_index(user_id, "trusted_contact", email)
    legacy_hash = Vault.blind_index("trusted_contact", email)

    Repo.with_tenant(user_id, fn ->
      case Repo.one(
             from(tc in TrustedContact,
               where: tc.email_hash in ^[scoped_hash, legacy_hash],
               limit: 1
             ),
             user_id: user_id
           ) do
        %TrustedContact{} = existing ->
          case existing
               |> TrustedContact.changeset(%{
                 user_id: user_id,
                 encrypted_email: email,
                 last_seen_at: now
               })
               |> Repo.update(user_id: user_id) do
            {:ok, saved} -> saved
            {:error, cs} -> Repo.rollback(cs)
          end

        nil ->
          case %TrustedContact{}
               |> TrustedContact.changeset(%{
                 user_id: user_id,
                 encrypted_email: email,
                 source: source,
                 last_seen_at: now
               })
               |> Repo.insert(user_id: user_id) do
            {:ok, saved} -> saved
            {:error, cs} -> Repo.rollback(cs)
          end
      end
    end)
  end

  @spec trusted_contact?(Ecto.UUID.t(), String.t()) :: boolean()
  def trusted_contact?(user_id, email) when is_binary(email) do
    scoped_hash = Vault.tenant_blind_index(user_id, "trusted_contact", email)
    legacy_hash = Vault.blind_index("trusted_contact", email)

    with_tenant_value!(user_id, fn ->
      from(tc in TrustedContact, where: tc.email_hash in ^[scoped_hash, legacy_hash])
      |> Repo.exists?(user_id: user_id)
    end)
  end

  @spec untrust_contact(Ecto.UUID.t(), String.t()) :: non_neg_integer()
  def untrust_contact(user_id, email) when is_binary(email) do
    scoped_hash = Vault.tenant_blind_index(user_id, "trusted_contact", email)
    legacy_hash = Vault.blind_index("trusted_contact", email)

    with_tenant_value!(user_id, fn ->
      {deleted, _} =
        from(tc in TrustedContact, where: tc.email_hash in ^[scoped_hash, legacy_hash])
        |> Repo.delete_all(user_id: user_id)

      deleted
    end)
  end

  @spec record_triage_example(Ecto.UUID.t(), map()) ::
          {:ok, TriageExample.t()} | {:error, Ecto.Changeset.t()}
  def record_triage_example(user_id, attrs) when is_map(attrs) do
    Repo.with_tenant(user_id, fn ->
      case %TriageExample{}
           |> TriageExample.changeset(Map.put(attrs, :user_id, user_id))
           |> Repo.insert(user_id: user_id) do
        {:ok, ex} -> ex
        {:error, cs} -> Repo.rollback(cs)
      end
    end)
  end

  @spec similar_triage_examples(Ecto.UUID.t(), [float()], keyword()) :: [
          %{example: TriageExample.t(), similarity: float()}
        ]
  def similar_triage_examples(user_id, query_embedding, opts \\ [])
      when is_list(query_embedding) do
    limit = Keyword.get(opts, :limit, 5)
    verdict = Keyword.get(opts, :verdict)

    with_tenant_value!(user_id, fn ->
      base =
        if verdict do
          from(te in TriageExample, where: te.verdict == ^verdict)
        else
          from(te in TriageExample)
        end

      base
      |> Repo.all(user_id: user_id)
      |> Enum.map(fn ex ->
        %{
          example: ex,
          similarity: Vault.Vector.cosine_similarity(query_embedding, ex.encrypted_embedding)
        }
      end)
      |> Enum.sort_by(& &1.similarity, :desc)
      |> Enum.take(limit)
    end)
  end

  @spec record_tracker_detections(Ecto.UUID.t(), Ecto.UUID.t(), [map()]) :: non_neg_integer()
  def record_tracker_detections(_user_id, _message_id, []), do: 0

  def record_tracker_detections(user_id, message_id, detections) when is_list(detections) do
    with_tenant_value!(user_id, fn ->
      Enum.reduce(detections, 0, fn attrs, count ->
        full =
          attrs
          |> Map.put(:user_id, user_id)
          |> Map.put(:message_id, message_id)

        case %TrackerDetection{}
             |> TrackerDetection.changeset(full)
             |> Repo.insert(user_id: user_id) do
          {:ok, _} -> count + 1
          {:error, _} -> count
        end
      end)
    end)
  end

  @spec create_blocking_rule(Ecto.UUID.t(), map()) ::
          {:ok, BlockingRule.t()} | {:error, Ecto.Changeset.t()}
  def create_blocking_rule(user_id, attrs) when is_map(attrs) do
    Repo.with_tenant(user_id, fn ->
      case %BlockingRule{}
           |> BlockingRule.changeset(Map.put(attrs, :user_id, user_id))
           |> Repo.insert(user_id: user_id) do
        {:ok, rule} -> rule
        {:error, cs} -> Repo.rollback(cs)
      end
    end)
  end

  @spec latest_playbook(Ecto.UUID.t()) :: TriagePlaybook.t() | nil
  def latest_playbook(user_id) do
    with_tenant_value!(user_id, fn ->
      from(p in TriagePlaybook, order_by: [desc: p.version], limit: 1)
      |> Repo.one(user_id: user_id)
    end)
  end

  @spec move_message_mailbox(Ecto.UUID.t(), Message.t(), String.t(), keyword()) ::
          {:ok, Message.t()} | {:error, Ecto.Changeset.t()}
  def move_message_mailbox(user_id, %Message{} = msg, dest_mailbox, opts \\ [])
      when is_binary(dest_mailbox) do
    record_previous? = Keyword.get(opts, :record_previous_mailbox, false)

    next_prev =
      cond do
        record_previous? and msg.mailbox != dest_mailbox -> msg.mailbox
        record_previous? -> msg.previous_mailbox
        true -> nil
      end

    next_uv = if(msg.mailbox != dest_mailbox, do: 0, else: msg.uid_validity)

    Repo.with_tenant(user_id, fn ->
      seq = Accounts.next_sync_seq!(user_id)

      from(m in Message,
        where:
          m.id != ^msg.id and m.account_id == ^msg.account_id and
            m.mailbox == ^dest_mailbox and m.uid_validity == ^next_uv and
            m.uid == ^msg.uid
      )
      |> Repo.delete_all(user_id: user_id)

      case msg
           |> Message.changeset(%{
             mailbox: dest_mailbox,
             previous_mailbox: next_prev,
             uid_validity: next_uv,
             sync_seq: seq
           })
           |> Repo.update(user_id: user_id) do
        {:ok, updated} -> updated
        {:error, cs} -> Repo.rollback(cs)
      end
    end)
  end

  @spec update_message_imap_location(
          Ecto.UUID.t(),
          Ecto.UUID.t(),
          String.t(),
          pos_integer(),
          pos_integer() | nil
        ) :: {:ok, Message.t()} | {:error, term()}
  def update_message_imap_location(
        user_id,
        message_id,
        new_mailbox,
        new_uid,
        new_uid_validity \\ nil
      )
      when is_binary(user_id) and is_binary(message_id) and is_binary(new_mailbox) and
             is_integer(new_uid) and new_uid > 0 do
    Repo.with_tenant(user_id, fn ->
      case Repo.get(Message, message_id, user_id: user_id) do
        %Message{} = msg ->
          eff_uv =
            cond do
              is_integer(new_uid_validity) and new_uid_validity > 0 -> new_uid_validity
              is_integer(msg.uid_validity) and msg.uid_validity > 0 -> msg.uid_validity
              true -> 1
            end

          if msg.mailbox == new_mailbox and msg.uid == new_uid and msg.uid_validity == eff_uv do
            {:ok, msg}
          else
            seq = Accounts.next_sync_seq!(user_id)

            from(m in Message,
              where:
                m.id != ^msg.id and m.account_id == ^msg.account_id and
                  m.mailbox == ^new_mailbox and m.uid_validity == ^eff_uv and
                  m.uid == ^new_uid
            )
            |> Repo.delete_all(user_id: user_id)

            msg
            |> Message.changeset(%{
              mailbox: new_mailbox,
              uid: new_uid,
              uid_validity: eff_uv,
              sync_seq: seq
            })
            |> Repo.update(user_id: user_id)
          end

        nil ->
          {:error, :not_found}
      end
    end)
    |> case do
      {:ok, {:ok, updated}} -> {:ok, updated}
      {:ok, {:error, _} = err} -> err
      err -> err
    end
  end

  @spec soft_delete_message(Ecto.UUID.t(), Message.t()) ::
          {:ok, Message.t()} | {:error, Ecto.Changeset.t()}
  def soft_delete_message(user_id, %Message{} = msg) do
    Repo.with_tenant(user_id, fn ->
      seq = Accounts.next_sync_seq!(user_id)

      case msg
           |> Message.changeset(%{deleted_at: DateTime.utc_now(), sync_seq: seq})
           |> Repo.update(user_id: user_id) do
        {:ok, updated} -> updated
        {:error, cs} -> Repo.rollback(cs)
      end
    end)
  end

  @spec soft_delete_all_trash_messages(Ecto.UUID.t()) :: [Message.t()]
  def soft_delete_all_trash_messages(user_id) when is_binary(user_id) do
    trash_names =
      (["Trash" | Enum.map(list_mail_accounts(user_id), &(&1.trash_mailbox || "Trash"))]
       |> Enum.uniq())

    with_tenant_value!(user_id, fn ->
      now = DateTime.utc_now()

      from(m in Message, where: m.mailbox in ^trash_names and is_nil(m.deleted_at))
      |> Repo.all(user_id: user_id)
      |> Enum.map(fn msg ->
        seq = Accounts.next_sync_seq!(user_id)

        msg
        |> Message.changeset(%{deleted_at: now, sync_seq: seq})
        |> Repo.update!(user_id: user_id)
      end)
    end)
  end

  @spec soft_delete_stale_uid_validity_messages(
          Ecto.UUID.t(),
          Ecto.UUID.t(),
          String.t(),
          pos_integer()
        ) :: [Message.t()]
  def soft_delete_stale_uid_validity_messages(user_id, account_id, mailbox, current_uid_validity)
      when is_binary(user_id) and is_binary(account_id) and is_binary(mailbox) and
             is_integer(current_uid_validity) do
    with_tenant_value!(user_id, fn ->
      stale =
        from(m in Message,
          where:
            m.account_id == ^account_id and m.mailbox == ^mailbox and is_nil(m.deleted_at) and
              m.uid_validity > 0 and m.uid_validity != ^current_uid_validity and m.uid > 0
        )
        |> Repo.all(user_id: user_id)

      now = DateTime.utc_now()

      Enum.flat_map(stale, fn msg ->
        seq = Accounts.next_sync_seq!(user_id)

        case msg
             |> Message.changeset(%{deleted_at: now, sync_seq: seq})
             |> Repo.update(user_id: user_id) do
          {:ok, deleted} -> [deleted]
          _ -> []
        end
      end)
    end)
  end

  # --- Encrypted Cross-Device Compose Drafts ---

  @spec list_compose_drafts(Ecto.UUID.t()) :: [ComposeDraft.t()]
  def list_compose_drafts(user_id) when is_binary(user_id) do
    with_tenant_value!(user_id, fn ->
      from(d in ComposeDraft,
        where: is_nil(d.deleted_at),
        order_by: [desc: d.updated_at]
      )
      |> Repo.all(user_id: user_id)
    end)
  end

  @spec upsert_compose_draft(Ecto.UUID.t(), Ecto.UUID.t(), Ecto.UUID.t() | nil, map()) ::
          {:ok, ComposeDraft.t()} | {:error, Ecto.Changeset.t()}
  def upsert_compose_draft(user_id, draft_id, account_id, payload)
      when is_binary(user_id) and is_binary(draft_id) and is_map(payload) do
    Repo.with_tenant(user_id, fn ->
      seq = Accounts.next_sync_seq!(user_id)
      existing = Repo.get(ComposeDraft, draft_id, user_id: user_id) || %ComposeDraft{id: draft_id}

      valid_acct_id =
        case account_id && Ecto.UUID.cast(account_id) do
          {:ok, uuid} ->
            if Repo.get(MailAccount, uuid, user_id: user_id), do: uuid, else: nil

          _ ->
            nil
        end

      attrs = %{
        id: draft_id,
        user_id: user_id,
        account_id: valid_acct_id,
        encrypted_payload: payload,
        sync_seq: seq,
        deleted_at: nil
      }

      case existing |> ComposeDraft.changeset(attrs) |> Repo.insert_or_update(user_id: user_id) do
        {:ok, saved} -> saved
        {:error, cs} -> Repo.rollback(cs)
      end
    end)
  end

  @spec delete_compose_draft(Ecto.UUID.t(), Ecto.UUID.t()) :: :ok
  def delete_compose_draft(user_id, draft_id) when is_binary(user_id) and is_binary(draft_id) do
    with_tenant_value!(user_id, fn ->
      if existing = Repo.get(ComposeDraft, draft_id, user_id: user_id) do
        seq = Accounts.next_sync_seq!(user_id)

        existing
        |> ComposeDraft.changeset(%{deleted_at: DateTime.utc_now(), sync_seq: seq})
        |> Repo.update!(user_id: user_id)
      end

      :ok
    end)
  end

  @spec list_trusted_contact_addresses(Ecto.UUID.t(), pos_integer()) :: [String.t()]
  def list_trusted_contact_addresses(user_id, limit \\ 200) when is_binary(user_id) do
    with_tenant_value!(user_id, fn ->
      from(tc in TrustedContact,
        order_by: [desc: tc.last_seen_at],
        limit: ^limit
      )
      |> Repo.all(user_id: user_id)
      |> Enum.map(& &1.encrypted_email)
      |> Enum.filter(&(is_binary(&1) and &1 != ""))
      |> Enum.uniq()
    end)
  end

  @doc """
  Returns true when `email` matches an opaque 32-byte HMAC-SHA256 digest synced from any of the
  user's Apple devices (`device_contact_digests`).
  """
  @spec device_contact?(Ecto.UUID.t(), String.t()) :: boolean()
  def device_contact?(user_id, email) when is_binary(user_id) and is_binary(email) do
    trimmed = String.trim(email)

    if trimmed == "" do
      false
    else
      digest = Vault.device_contact_digest(user_id, trimmed)

      with_tenant_value!(user_id, fn ->
        from(dcd in DeviceContactDigest, where: dcd.email_digest == ^digest)
        |> Repo.exists?(user_id: user_id)
      end)
    end
  end

  @doc """
  Atomically replaces a device's blind contact digests (`device_key`) with a fresh deduplicated set
  of 32-byte HMAC-SHA256 digests (`<= 10_000`) and rescues any non-suspicious quarantined messages
  from senders now recognized across the user's synced device Contacts.
  """
  @spec replace_device_contact_digests(Ecto.UUID.t(), [binary()], keyword()) ::
          {:ok, %{stored_count: non_neg_integer(), rescued_count: non_neg_integer()}}
  def replace_device_contact_digests(user_id, raw_digests, opts \\ [])
      when is_binary(user_id) and is_list(raw_digests) do
    device_key =
      case Keyword.get(opts, :device_key, "default") do
        k when is_binary(k) and k != "" -> String.slice(k, 0, 128)
        _ -> "default"
      end

    valid_digests =
      raw_digests
      |> Enum.filter(&(is_binary(&1) and byte_size(&1) == 32))
      |> Enum.uniq()
      |> Enum.take(10_000)

    now = DateTime.utc_now()

    {:ok, {stored, all_digests}} =
      Repo.with_tenant(user_id, fn ->
        from(dcd in DeviceContactDigest, where: dcd.device_key == ^device_key)
        |> Repo.delete_all(user_id: user_id)

        count =
          valid_digests
          |> Enum.chunk_every(500)
          |> Enum.reduce(0, fn chunk, acc ->
            rows =
              Enum.map(chunk, fn bin ->
                %{
                  id: Ecto.UUID.generate(),
                  user_id: user_id,
                  device_key: device_key,
                  email_digest: bin,
                  inserted_at: now
                }
              end)

            {inserted, _} = Repo.insert_all(DeviceContactDigest, rows, user_id: user_id)
            acc + inserted
          end)

        union_set =
          from(dcd in DeviceContactDigest, select: dcd.email_digest, distinct: true)
          |> Repo.all(user_id: user_id)
          |> MapSet.new()

        {count, union_set}
      end)

    rescued = rescue_quarantined_device_contacts(user_id, all_digests)

    if rescued > 0 do
      Phoenix.PubSub.broadcast(
        Cennad.PubSub,
        Cennad.Runtime.user_topic(user_id),
        {:sync_required, %{user_id: user_id, reason: "contacts_rescued"}}
      )
    end

    {:ok, %{stored_count: stored, rescued_count: rescued}}
  end

  defp rescue_quarantined_device_contacts(_user_id, digest_set) when map_size(digest_set) == 0,
    do: 0

  defp rescue_quarantined_device_contacts(user_id, digest_set) do
    {personal_cat, candidates} =
      with_tenant_value!(user_id, fn ->
        cats =
          Category
          |> order_by([c], asc: c.sort_order, asc: c.name)
          |> Repo.all(user_id: user_id)

        quarantine_cat = Enum.find(cats, &(&1.slug == "quarantine"))
        personal_cat = Enum.find(cats, &(&1.slug == "personal"))

        msgs =
          if quarantine_cat && personal_cat do
            from(m in Message, where: m.category_id == ^quarantine_cat.id and is_nil(m.deleted_at))
            |> Repo.all(user_id: user_id)
            |> Enum.filter(fn msg ->
              env = msg.encrypted_envelope || %{}
              prov = msg.provenance || %{}
              from_addr = to_string(env["from_address"] || "")
              trust_level = to_string(prov["trust_level"] || "")

              from_addr != "" and trust_level != "suspicious" and
                not Cennad.Triage.automated_sender_address?(from_addr) and
                MapSet.member?(digest_set, Vault.device_contact_digest(user_id, from_addr))
            end)
          else
            []
          end

        {personal_cat, msgs}
      end)

    if personal_cat && candidates != [] do
      Enum.reduce(candidates, 0, fn msg, count ->
        # Execute any IMAP move OUTSIDE the DB transaction, then persist row atomically inside with_tenant
        moved_loc =
          if msg.mailbox != "INBOX" and msg.uid > 0 do
            case Cennad.Runtime.move_messages(
                   user_id,
                   msg.account_id,
                   msg.mailbox,
                   [msg.uid],
                   "INBOX"
                 ) do
              {:ok, %{uid_validity: dv, uid_map: uid_map}} ->
                {Map.get(uid_map, msg.uid), dv}

              _ ->
                {nil, nil}
            end
          else
            {nil, nil}
          end

        {new_uid, new_uv} =
          case moved_loc do
            {u, dv} when is_integer(u) and u > 0 -> {u, dv || msg.uid_validity}
            _ -> {msg.uid, msg.uid_validity}
          end

        case update_message_by_id(user_id, msg.id, %{
               mailbox: "INBOX",
               uid: new_uid,
               uid_validity: new_uv,
               category_id: personal_cat.id,
               spam_score: 0.0,
               triage_status: "classified",
               ai_model: "device_contacts",
               ai_reasoning_encrypted: "Sender matched your Contacts"
             }) do
          {:ok, _} -> count + 1
          _ -> count
        end
      end)
    else
      0
    end
  end

  @doc """
  Scans existing non-deleted messages for `user_id` and moves verified OTP, login-notification,
  password-reset, and security-alert messages into the `security` category, bumping `sync_seq`
  so connected clients receive the updated categorization automatically.
  """
  @spec backfill_security_messages(Ecto.UUID.t()) :: non_neg_integer()
  def backfill_security_messages(user_id) when is_binary(user_id) do
    updated_count =
      with_tenant_value!(user_id, fn ->
        security_cat =
          Category
          |> where([c], c.slug == "security")
          |> Repo.one(user_id: user_id)

        if is_nil(security_cat) do
          0
        else
          quarantine_cat =
            Category
            |> where([c], c.slug == "quarantine")
            |> Repo.one(user_id: user_id)

          from(m in Message, where: is_nil(m.deleted_at) and m.category_id != ^security_cat.id)
          |> Repo.all(user_id: user_id)
          |> Enum.reduce(0, fn msg, acc ->
            if quarantine_cat && msg.category_id == quarantine_cat.id do
              acc
            else
              env = msg.encrypted_envelope || %{}
              prov = msg.provenance || %{}
              disguised = prov["disguised_links"] || []

              case Cennad.Triage.detect_security_notification(
                     env,
                     env["preview"] || "",
                     prov,
                     disguised
                   ) do
                {:matched, priority, reason} ->
                  seq = Accounts.next_sync_seq!(user_id)

                  msg
                  |> Message.changeset(%{
                    category_id: security_cat.id,
                    priority: priority,
                    ai_model: "security_detector",
                    ai_reasoning_encrypted: reason,
                    sync_seq: seq
                  })
                  |> Repo.update!(user_id: user_id)

                  acc + 1

                :none ->
                  acc
              end
            end
          end)
        end
      end)

    if updated_count > 0 do
      Phoenix.PubSub.broadcast(
        Cennad.PubSub,
        Cennad.Runtime.user_topic(user_id),
        {:sync_required, %{user_id: user_id, reason: "security_backfill"}}
      )
    end

    updated_count
  end

  defp with_tenant_value!(user_id, fun) do
    {:ok, value} = Repo.with_tenant(user_id, fun)
    value
  end

  defp fetch_attr!(map, key) do
    case Map.fetch(map, key) do
      {:ok, val} -> val
      :error -> Map.fetch!(map, Atom.to_string(key))
    end
  end
end
