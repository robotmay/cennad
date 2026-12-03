defmodule Cennad.Ingest do
  @moduledoc """
  In-memory email ingestion and on-demand client hydration pipeline.

  Coordinates `Runtime.hydrate_messages/5` (`BODY.PEEK[]`) -> `MIME.parse/1` ->
  `Provenance.analyze/2` -> `TrackerInspector.inspect_and_sanitize/2` ->
  `Triage.evaluate_message/5` -> metadata persistence + live WebSocket push,
  discarding all body/attachment bytes immediately afterward.
  """
  import Ecto.Query

  alias Cennad.{Mail, MIME, Provenance, Repo, Runtime, Triage}
  alias Cennad.Mail.{Category, Message}
  alias Cennad.Privacy.TrackerInspector
  alias Cennad.Workers.TriageRetryWorker

  @doc """
  Processes newly arrived IMAP UIDs in memory for `event.user_id`.
  """
  @spec process_new_uids(map(), keyword()) :: {:ok, [Message.t()]} | {:error, term()}
  def process_new_uids(
        %{
          user_id: user_id,
          account_id: account_id,
          mailbox: mailbox,
          uid_validity: uid_validity,
          uids: uids
        } = event,
        opts \\ []
      )
      when is_binary(user_id) and is_list(uids) do
    Process.flag(:sensitive, true)
    enqueue_retry? = Keyword.get(opts, :enqueue_retry_on_ai_error, true)
    ai_overrides = Keyword.get(opts, :ai_config)
    is_backfill? = Keyword.get(opts, :is_backfill, Map.get(event, :is_backfill, false))
    cap_days = if is_backfill?, do: Cennad.Accounts.backfill_classify_days(user_id), else: 0

    with %Mail.MailAccount{} = account <- Mail.get_mail_account(user_id, account_id) do
      effective_ai_cfg = ai_overrides || account.ai_config || %{}
      eff_uid_val = uid_validity || account.inbox_uid_validity || 1

      Phoenix.PubSub.broadcast(
        Cennad.PubSub,
        Runtime.user_topic(user_id),
        {:sync_progress,
         %{user_id: user_id, account_id: account_id, state: "syncing", total: length(uids)}}
      )

      persisted =
        uids
        |> Enum.chunk_every(8)
        |> Enum.flat_map(fn uid_batch ->
          case Runtime.hydrate_messages(
                 user_id,
                 account_id,
                 mailbox,
                 uid_batch,
                 ["UID", "FLAGS", "RFC822.SIZE", "INTERNALDATE", "BODY.PEEK[]"],
                 45_000
               ) do
            {:ok, fetched_list} ->
              ingest_fetched_batch_concurrently(
                user_id,
                account,
                mailbox,
                eff_uid_val,
                fetched_list,
                effective_ai_cfg,
                enqueue_retry?,
                not is_backfill?,
                cap_days
              )

            {:error, _} ->
              []
          end
        end)

      Phoenix.PubSub.broadcast(
        Cennad.PubSub,
        Runtime.user_topic(user_id),
        {:sync_progress,
         %{user_id: user_id, account_id: account_id, state: "idle", synced: length(persisted)}}
      )

      {:ok, persisted}
    else
      nil -> {:error, :account_not_found}
    end
  end

  @doc """
  Performs a full historical mailbox backfill for `account_id` on a dedicated background
  IMAP connection (so `ImapCommandWorker` stays completely free for interactive UI actions),
  seeding `trusted_contacts` from `Sent` first and ingesting all missing `INBOX` UIDs
  newest-first with bounded concurrency.
  """
  @spec start_full_backfill(Ecto.UUID.t(), Ecto.UUID.t()) ::
          {:ok, %{queued: boolean(), account: Mail.MailAccount.t()}} | {:error, term()}
  def start_full_backfill(user_id, account_id)
      when is_binary(user_id) and is_binary(account_id) do
    case Mail.get_mail_account(user_id, account_id) do
      %Mail.MailAccount{} = account ->
        {:ok, updated} =
          Mail.set_account_backfill_state(
            user_id,
            account_id,
            "running",
            account.backfill_pending_count || 0
          )

        {:ok, _pid} =
          Runtime.async_in_user_tree(user_id, fn ->
            run_dedicated_full_backfill(user_id, updated)
          end)

        {:ok, %{queued: true, account: updated}}

      nil ->
        {:error, :account_not_found}
    end
  end

  @doc """
  Hydrates sanitized body + attachment manifests on demand for `message_ids` belonging
  to `user_id`, grouped into a single batched IMAP `BODY.PEEK[]` call per mailbox.
  """
  @spec hydrate_for_client(Ecto.UUID.t(), [Ecto.UUID.t()]) :: {:ok, [map()]}
  def hydrate_for_client(user_id, message_ids) when is_binary(user_id) and is_list(message_ids) do
    Process.flag(:sensitive, true)

    valid_ids =
      Enum.filter(message_ids, fn id ->
        is_binary(id) and match?({:ok, _}, Ecto.UUID.cast(id))
      end)

    messages =
      if valid_ids == [] do
        []
      else
        from(m in Message, where: m.id in ^valid_ids)
        |> Repo.all(user_id: user_id)
      end

    {synthetic_msgs, imap_msgs} = Enum.split_with(messages, &(&1.uid < 0))

    synthetic_hydrated =
      Enum.map(synthetic_msgs, fn msg ->
        env = msg.encrypted_envelope || %{}

        %{
          message_id: msg.id,
          text_plain: env["preview"] || "",
          html_sanitized: nil,
          remote_image_count: 0,
          blocked_beacon_count: 0,
          unwrapped_link_count: 0,
          disguised_links: [],
          attachments: []
        }
      end)

    hydrated =
      imap_msgs
      |> Enum.group_by(&{&1.account_id, &1.mailbox})
      |> Enum.flat_map(fn {{account_id, mailbox}, group_msgs} ->
        group_msgs
        |> Enum.chunk_every(5)
        |> Enum.flat_map(fn batch_msgs ->
          uids = Enum.map(batch_msgs, & &1.uid)

          case Runtime.hydrate_messages(
                 user_id,
                 account_id,
                 mailbox,
                 uids,
                 ["UID", "FLAGS", "RFC822.SIZE", "INTERNALDATE", "BODY.PEEK[]"],
                 45_000
               ) do
            {:ok, raw_items} ->
              by_uid = Map.new(raw_items, &{&1.uid, &1})

              Enum.flat_map(batch_msgs, fn msg ->
                case Map.get(by_uid, msg.uid) do
                  %{bodies: %{"BODY[]" => raw}} when is_binary(raw) ->
                    [format_hydrated_payload(user_id, msg, raw)]

                  _ ->
                    []
                end
              end)

            {:error, _} ->
              []
          end
        end)
      end)

    {:ok, synthetic_hydrated ++ hydrated}
  end

  @spec serialize_message_metadata(Message.t(), %{optional(Ecto.UUID.t()) => Category.t()}) ::
          map()
  def serialize_message_metadata(%Message{} = msg, categories_by_id \\ %{}) do
    cat = msg.category_id && Map.get(categories_by_id, msg.category_id)

    %{
      id: msg.id,
      account_id: msg.account_id,
      mailbox: msg.mailbox,
      previous_mailbox: msg.previous_mailbox,
      uid: msg.uid,
      uid_validity: msg.uid_validity,
      message_id_header: msg.message_id_header,
      thread_key: msg.thread_key,
      flags: msg.flags,
      internal_date: msg.internal_date,
      size_bytes: msg.size_bytes,
      has_attachments: msg.has_attachments,
      envelope: msg.encrypted_envelope,
      category_id: msg.category_id,
      category_slug: cat && cat.slug,
      priority: msg.priority,
      spam_score: msg.spam_score,
      triage_status: msg.triage_status,
      ai_model: msg.ai_model,
      ai_reasoning: msg.ai_reasoning_encrypted,
      provenance: msg.provenance,
      tracker_count: msg.tracker_count,
      unsubscribe_info: msg.unsubscribe_info,
      sync_seq: msg.sync_seq,
      deleted_at: msg.deleted_at,
      inserted_at: msg.inserted_at
    }
  end

  # Internal single-message pipeline

  defp ingest_single_raw(
         user_id,
         account,
         mailbox,
         uid_validity,
         fetched,
         raw,
         ai_cfg,
         enqueue_retry?,
         allow_move_to_junk?,
         backfill_cap_days
       ) do
    uid = fetched.uid
    mime = MIME.parse(raw)
    prov = Provenance.analyze(mime)

    true_date =
      MIME.parse_email_datetime(
        Map.get(fetched, :internal_date_raw),
        mime.envelope.date_raw
      )

    privacy =
      TrackerInspector.inspect_and_sanitize(mime.html_raw,
        user_id: user_id,
        sender_domain: mime.envelope.from_domain,
        inline_cids: mime.inline_cids
      )

    prov_with_links =
      if privacy.disguised_links != [] do
        warnings =
          prov.warnings ++
            Enum.map(privacy.disguised_links, fn dl ->
              "Link text claims #{dl.visible_domain} but points to #{dl.actual_domain}"
            end)

        Map.merge(prov, %{
          warnings: warnings,
          trust_level: "suspicious",
          disguised_links: privacy.disguised_links
        })
      else
        Map.put(prov, :disguised_links, [])
      end

    exceeds_backfill_cap? =
      is_integer(backfill_cap_days) and backfill_cap_days > 0 and
        DateTime.diff(DateTime.utc_now(), true_date, :second) > backfill_cap_days * 86_400

    triage_outcome =
      if exceeds_backfill_cap? do
        Triage.evaluate_backfill_capped_message(
          user_id,
          mime,
          prov_with_links,
          privacy,
          backfill_cap_days
        )
      else
        Triage.evaluate_message(user_id, mime, prov_with_links, privacy, ai_cfg)
      end

    {triage_attrs, move_to_junk?, notify_policy} =
      case triage_outcome do
        {:ok, verdict} ->
          {%{
             category_id: verdict.category_id,
             priority: verdict.priority,
             spam_score: verdict.spam_score,
             triage_status: Map.get(verdict, :triage_status, "triaged"),
             ai_model: verdict.ai_model,
             ai_reasoning_encrypted: verdict.reasoning
           }, verdict.move_to_junk, verdict.notify_policy}

        {:error, :missing_ai_api_key} ->
          fallback_cat = Mail.get_category_by_slug(user_id, "personal")

          {%{
             category_id: fallback_cat && fallback_cat.id,
             priority: "normal",
             spam_score: nil,
             triage_status: "pending",
             ai_model: "unconfigured",
             ai_reasoning_encrypted:
               "AI API key not configured yet; provenance & tracker checks applied"
           }, false, "silent_badge"}

        {:error, _reason} ->
          {%{
             category_id: nil,
             priority: "normal",
             spam_score: nil,
             triage_status: "pending",
             ai_model: nil,
             ai_reasoning_encrypted: nil
           }, false, "none"}
      end

    effective_mailbox =
      if allow_move_to_junk? and move_to_junk? and mailbox == "INBOX" do
        case Runtime.move_messages(user_id, account.id, "INBOX", [uid], account.junk_mailbox) do
          {:ok, :ok} -> account.junk_mailbox
          _ -> mailbox
        end
      else
        mailbox
      end

    msg_attrs =
      Map.merge(
        %{
          account_id: account.id,
          mailbox: effective_mailbox,
          uid: uid,
          uid_validity: uid_validity,
          message_id_header: mime.envelope.message_id,
          thread_key: mime.envelope.thread_key,
          flags: Map.get(fetched, :flags, []),
          internal_date: true_date,
          size_bytes: Map.get(fetched, :size_bytes, byte_size(raw)),
          has_attachments: mime.has_attachments,
          encrypted_envelope: stringify_envelope(mime.envelope),
          provenance: stringify_map(prov_with_links),
          tracker_count: length(privacy.detections),
          unsubscribe_info: stringify_map(prov_with_links.unsubscribe)
        },
        triage_attrs
      )

    with {:ok, msg} <- Mail.upsert_message_metadata(user_id, msg_attrs) do
      if privacy.detections != [] do
        _ = Mail.record_tracker_detections(user_id, msg.id, privacy.detections)
      end

      if msg.triage_status == "pending" and msg.ai_model != "unconfigured" and enqueue_retry? do
        _ =
          TriageRetryWorker.enqueue_safe(%{
            user_id: user_id,
            account_id: account.id,
            mailbox: effective_mailbox,
            uid: uid,
            uid_validity: uid_validity
          })
      end

      categories_map = Mail.list_categories(user_id) |> Map.new(&{&1.id, &1})

      live_payload = %{
        user_id: user_id,
        notify_policy: notify_policy,
        message: serialize_message_metadata(msg, categories_map),
        hydrated: %{
          message_id: msg.id,
          text_plain: mime.text_plain,
          html_sanitized: privacy.html_sanitized,
          remote_image_count: privacy.remote_image_count,
          blocked_beacon_count: privacy.blocked_beacon_count,
          unwrapped_link_count: privacy.unwrapped_link_count,
          disguised_links: privacy.disguised_links,
          attachments: mime.attachments
        }
      }

      Phoenix.PubSub.broadcast(
        Cennad.PubSub,
        Runtime.user_topic(user_id),
        {:mail_synced, live_payload}
      )

      if allow_move_to_junk? and effective_mailbox == "INBOX" do
        _ = Cennad.Push.APNs.notify_new_message(user_id, msg, notify_policy)
      end

      {:ok, msg}
    end
  end

  defp format_hydrated_payload(user_id, msg, raw) do
    mime = MIME.parse(raw)

    privacy =
      TrackerInspector.inspect_and_sanitize(mime.html_raw,
        user_id: user_id,
        sender_domain: mime.envelope.from_domain,
        inline_cids: mime.inline_cids
      )

    %{
      message_id: msg.id,
      text_plain: mime.text_plain,
      html_sanitized: privacy.html_sanitized,
      remote_image_count: privacy.remote_image_count,
      blocked_beacon_count: privacy.blocked_beacon_count,
      unwrapped_link_count: privacy.unwrapped_link_count,
      disguised_links: privacy.disguised_links,
      attachments: mime.attachments
    }
  end

  defp stringify_envelope(env) do
    %{
      "subject" => env.subject,
      "from_name" => env.from_name,
      "from_address" => env.from_address,
      "from_domain" => env.from_domain,
      "to" => Enum.map(env.to, &stringify_map/1),
      "cc" => Enum.map(env.cc, &stringify_map/1),
      "reply_to" => Enum.map(env.reply_to, &stringify_map/1),
      "return_path" => env.return_path,
      "date_raw" => env.date_raw,
      "preview" => env.preview
    }
  end

  defp stringify_map(map) when is_map(map) do
    Jason.encode!(map) |> Jason.decode!()
  end

  defp ingest_fetched_batch_concurrently(
         user_id,
         account,
         mailbox,
         uid_validity,
         fetched_list,
         ai_cfg,
         enqueue_retry?,
         allow_move_to_junk?,
         backfill_cap_days
       ) do
    fetched_list
    |> Task.async_stream(
      fn fetched ->
        Process.flag(:sensitive, true)
        raw = get_in(fetched, [:bodies, "BODY[]"]) || ""

        ingest_single_raw(
          user_id,
          account,
          mailbox,
          uid_validity,
          fetched,
          raw,
          ai_cfg,
          enqueue_retry?,
          allow_move_to_junk?,
          backfill_cap_days
        )
      end,
      max_concurrency: 3,
      timeout: 60_000,
      on_timeout: :kill_task
    )
    |> Enum.flat_map(fn
      {:ok, {:ok, msg}} -> [msg]
      _ -> []
    end)
  end

  defp run_dedicated_full_backfill(user_id, %Mail.MailAccount{} = account) do
    Process.flag(:sensitive, true)
    creds = account.encrypted_credentials || %{}
    transport = Application.get_env(:cennad, :imap_transport, Cennad.IMAP.Transport.SSL)

    with {:ok, client} <-
           Cennad.IMAP.Client.connect(
             host: account.imap_host,
             port: account.imap_port,
             transport: transport,
             timeout: 30_000
           ) do
      try do
        with {:ok, client} <-
               Cennad.IMAP.Client.login(client, creds["username"], creds["password"]) do
          # 1. Seed trusted_contacts from recent Sent recipients for fast 0ms Personal recognition
          client = maybe_seed_sent_contacts(user_id, account, client)

          # 2. Discover all INBOX UIDs not yet ingested (plus any previously age-capped UIDs
          # that now fall within an expanded backfill_classify_days setting), sorted newest-first
          with {:ok, client, info} <- Cennad.IMAP.Client.select(client, "INBOX"),
               {:ok, client, all_uids} <- Cennad.IMAP.Client.uid_search(client, "ALL") do
            uid_val = info.uid_validity || account.inbox_uid_validity || 1
            cap_days = Cennad.Accounts.backfill_classify_days(user_id)

            existing_rows =
              from(m in Message,
                where: m.account_id == ^account.id and m.mailbox == "INBOX",
                select: {m.uid, m.triage_status, m.internal_date}
              )
              |> Repo.all(user_id: user_id)

            now = DateTime.utc_now()

            already_done_uids =
              existing_rows
              |> Enum.reject(fn {_uid, status, idate} ->
                status == "skipped_age_cap" and
                  (cap_days == 0 or
                     (match?(%DateTime{}, idate) and
                        DateTime.diff(now, idate, :second) <= cap_days * 86_400))
              end)
              |> Enum.map(&elem(&1, 0))
              |> MapSet.new()

            missing_desc =
              all_uids
              |> Enum.reject(&MapSet.member?(already_done_uids, &1))
              |> Enum.sort(:desc)

            total_missing = length(missing_desc)
            _ = Mail.set_account_backfill_state(user_id, account.id, "running", total_missing)

            Phoenix.PubSub.broadcast(
              Cennad.PubSub,
              Runtime.user_topic(user_id),
              {:sync_progress,
               %{
                 user_id: user_id,
                 account_id: account.id,
                 state: "backfilling",
                 total: total_missing
               }}
            )

            {final_client, total_synced} =
              Enum.reduce(Enum.chunk_every(missing_desc, 8), {client, 0}, fn uid_batch,
                                                                             {cur_client, count} ->
                case Cennad.IMAP.Client.uid_fetch(
                       cur_client,
                       uid_batch,
                       ["UID", "FLAGS", "RFC822.SIZE", "INTERNALDATE", "BODY.PEEK[]"]
                     ) do
                  {:ok, next_client, fetched_list} ->
                    saved =
                      ingest_fetched_batch_concurrently(
                        user_id,
                        account,
                        "INBOX",
                        uid_val,
                        fetched_list,
                        account.ai_config || %{},
                        true,
                        false,
                        cap_days
                      )

                    new_count = count + length(saved)
                    remaining = max(total_missing - new_count, 0)

                    _ =
                      Mail.set_account_backfill_state(
                        user_id,
                        account.id,
                        "running",
                        remaining
                      )

                    {next_client, new_count}

                  {:error, _} ->
                    {cur_client, count}
                end
              end)

            _ = final_client
            _ = Mail.set_account_backfill_state(user_id, account.id, "completed", 0)

            Phoenix.PubSub.broadcast(
              Cennad.PubSub,
              Runtime.user_topic(user_id),
              {:sync_progress,
               %{user_id: user_id, account_id: account.id, state: "idle", synced: total_synced}}
            )

            :completed
          end
        end
      after
        Cennad.IMAP.Client.close(client)
      end
    end
    |> case do
      :completed ->
        :ok

      _ ->
        _ =
          Mail.set_account_backfill_state(
            user_id,
            account.id,
            "awaiting_confirmation",
            account.backfill_pending_count || 0
          )

        :error
    end
  end

  defp maybe_seed_sent_contacts(user_id, account, client) do
    case Cennad.IMAP.Client.examine(client, account.sent_mailbox || "Sent") do
      {:ok, client, _info} ->
        case Cennad.IMAP.Client.uid_search(client, "ALL") do
          {:ok, client, sent_uids} when sent_uids != [] ->
            recent_sent = sent_uids |> Enum.sort() |> Enum.take(-200)

            case Cennad.IMAP.Client.uid_fetch(client, recent_sent, ["UID", "BODY.PEEK[HEADER]"]) do
              {:ok, client, items} ->
                for item <- items do
                  raw_hdr = get_in(item, [:bodies, "BODY[HEADER]"]) || ""
                  parsed = MIME.parse(raw_hdr <> "\r\n\r\n")

                  for entry <- (parsed.envelope.to || []) ++ (parsed.envelope.cc || []),
                      is_binary(entry.address) and entry.address != "" and
                        not Triage.automated_sender_address?(entry.address) do
                    _ = Mail.trust_contact(user_id, entry.address, "sent")
                  end
                end

                client

              _ ->
                client
            end

          {:ok, client, _} ->
            client

          _ ->
            client
        end

      _ ->
        client
    end
  end

  @doc """
  Synchronizes the latest messages (up to `limit`, default 40) from a non-INBOX folder
  (`"sent"`, `"archive"`, or `"trash"`) across all active mail accounts for `user_id`.
  """
  @spec sync_mailbox_folder(Ecto.UUID.t(), String.t(), pos_integer()) :: {:ok, non_neg_integer()}
  def sync_mailbox_folder(user_id, folder_role, limit \\ 40)
      when folder_role in ["sent", "archive", "trash"] do
    accounts = Mail.list_mail_accounts(user_id) |> Enum.filter(&(&1.status == "active"))

    total =
      Enum.reduce(accounts, 0, fn account, acc ->
        mailbox_name =
          case folder_role do
            "sent" -> account.sent_mailbox || "Sent"
            "archive" -> account.archive_mailbox || "Archive"
            "trash" -> account.trash_mailbox || "Trash"
          end

        acc + sync_single_account_folder(user_id, account, mailbox_name, limit)
      end)

    {:ok, total}
  end

  defp sync_single_account_folder(user_id, account, mailbox_name, limit) do
    Process.flag(:sensitive, true)
    creds = account.encrypted_credentials || %{}
    transport = Application.get_env(:cennad, :imap_transport, Cennad.IMAP.Transport.SSL)

    with {:ok, client} <-
           Cennad.IMAP.Client.connect(
             host: account.imap_host,
             port: account.imap_port,
             transport: transport,
             timeout: 20_000
           ) do
      try do
        with {:ok, client} <-
               Cennad.IMAP.Client.login(client, creds["username"], creds["password"]),
             {:ok, client, info} <- Cennad.IMAP.Client.examine(client, mailbox_name),
             {:ok, client, all_uids} <- Cennad.IMAP.Client.uid_search(client, "ALL") do
          uid_val = info.uid_validity || 1

          existing_uids =
            from(m in Message,
              where: m.account_id == ^account.id and m.mailbox == ^mailbox_name,
              select: m.uid
            )
            |> Repo.all(user_id: user_id)
            |> MapSet.new()

          target_uids =
            all_uids
            |> Enum.sort(:desc)
            |> Enum.take(limit)
            |> Enum.reject(&MapSet.member?(existing_uids, &1))

          case Cennad.IMAP.Client.uid_fetch(
                 client,
                 target_uids,
                 ["UID", "FLAGS", "RFC822.SIZE", "INTERNALDATE", "BODY.PEEK[]"]
               ) do
            {:ok, _client, fetched_list} ->
              Enum.count(fetched_list, fn fetched ->
                raw = get_in(fetched, [:bodies, "BODY[]"]) || ""

                ingest_folder_message_without_ai(
                  user_id,
                  account,
                  mailbox_name,
                  uid_val,
                  fetched,
                  raw
                )
              end)

            _ ->
              0
          end
        else
          _ -> 0
        end
      after
        Cennad.IMAP.Client.close(client)
      end
    else
      _ -> 0
    end
  end

  defp ingest_folder_message_without_ai(user_id, account, mailbox_name, uid_val, fetched, raw) do
    uid = fetched.uid
    mime = MIME.parse(raw)
    prov = Provenance.analyze(mime)

    privacy =
      TrackerInspector.inspect_and_sanitize(mime.html_raw,
        user_id: user_id,
        sender_domain: mime.envelope.from_domain,
        inline_cids: mime.inline_cids
      )

    true_date =
      MIME.parse_email_datetime(
        Map.get(fetched, :internal_date_raw),
        mime.envelope.date_raw
      )

    msg_id_hdr = mime.envelope.message_id

    existing_synthetic =
      if is_binary(msg_id_hdr) and msg_id_hdr != "" do
        from(m in Message,
          where:
            m.account_id == ^account.id and m.mailbox == ^mailbox_name and m.uid < 0 and
              m.message_id_header == ^msg_id_hdr,
          limit: 1
        )
        |> Repo.one(user_id: user_id)
      else
        nil
      end

    if existing_synthetic do
      seq = Cennad.Accounts.next_sync_seq!(user_id)

      existing_synthetic
      |> Message.changeset(%{
        uid: uid,
        uid_validity: uid_val,
        flags: Map.get(fetched, :flags, ["\\Seen"]),
        internal_date: true_date,
        size_bytes: Map.get(fetched, :size_bytes, byte_size(raw)),
        sync_seq: seq
      })
      |> Repo.update(user_id: user_id)
      |> case do
        {:ok, _} -> true
        _ -> false
      end
    else
      attrs = %{
        account_id: account.id,
        mailbox: mailbox_name,
        uid: uid,
        uid_validity: uid_val,
        message_id_header: msg_id_hdr,
        thread_key: mime.envelope.thread_key,
        flags: Map.get(fetched, :flags, ["\\Seen"]),
        internal_date: true_date,
        size_bytes: Map.get(fetched, :size_bytes, byte_size(raw)),
        has_attachments: mime.has_attachments,
        encrypted_envelope: stringify_envelope(mime.envelope),
        provenance: stringify_map(prov),
        tracker_count: length(privacy.detections),
        unsubscribe_info: stringify_map(prov.unsubscribe),
        priority: "normal",
        spam_score: 0.0,
        triage_status: "triaged",
        ai_model: "folder_sync"
      }

      match?({:ok, _}, Mail.upsert_message_metadata(user_id, attrs))
    end
  end
end
