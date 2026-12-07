defmodule Cennad.Ingest do
  @moduledoc """
  In-memory email ingestion and on-demand client hydration pipeline.

  Coordinates `Runtime.hydrate_messages/5` (`BODY.PEEK[]`) -> `MIME.parse/1` ->
  `Provenance.analyze/2` -> `TrackerInspector.inspect_and_sanitize/2` ->
  `Triage.evaluate_message/5` -> metadata persistence + live WebSocket push,
  discarding all body/attachment bytes immediately afterward.
  """
  import Ecto.Query
  require Logger

  alias Cennad.{Mail, MIME, Provenance, Repo, Runtime, Triage}
  alias Cennad.Mail.{Category, Message}
  alias Cennad.Privacy.TrackerInspector
  alias Cennad.Workers.{ImapExpungeWorker, TriageRetryWorker}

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
    gap_reconcile? = Keyword.get(opts, :gap_reconcile, Map.get(event, :gap_reconcile, false))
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
              if length(fetched_list) < length(uid_batch) do
                Logger.warning(
                  "IMAP hydrate_messages partial result account_id=#{account_id} requested=#{length(uid_batch)} fetched=#{length(fetched_list)}"
                )
              end

              ingest_fetched_batch_concurrently(
                user_id,
                account,
                mailbox,
                eff_uid_val,
                fetched_list,
                effective_ai_cfg,
                enqueue_retry?,
                not is_backfill?,
                cap_days,
                is_backfill?,
                gap_reconcile?
              )

            {:error, reason} ->
              Logger.warning(
                "IMAP hydrate_messages failed for account_id=#{account_id} batch_count=#{length(uid_batch)} reason=#{inspect(reason)}"
              )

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

        oban_manual? = Keyword.get(Application.get_env(:cennad, Oban, []), :testing) == :manual

        enqueued? =
          if not oban_manual? do
            try do
              match?({:ok, _}, Cennad.Workers.BackfillWorker.enqueue_safe(user_id, account_id))
            rescue
              _ -> false
            catch
              :exit, _ -> false
            end
          else
            false
          end

        if not enqueued? do
          {:ok, _pid} =
            Runtime.async_in_user_tree(user_id, fn ->
              run_dedicated_full_backfill(user_id, updated)
            end)
        end

        {:ok, %{queued: true, account: updated}}

      nil ->
        {:error, :account_not_found}
    end
  end

  @doc """
  Synchronous entrypoint for `Cennad.Workers.BackfillWorker` to execute a resumable
  historical backfill and return `:ok` or `:error`.
  """
  @spec run_full_backfill_sync(Ecto.UUID.t(), Mail.MailAccount.t()) :: :ok | :error
  def run_full_backfill_sync(user_id, %Mail.MailAccount{} = account) when is_binary(user_id) do
    run_dedicated_full_backfill(user_id, account)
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
        case recover_and_hydrate_by_message_id(user_id, msg) do
          {:ok, hydrated_payload} ->
            hydrated_payload

          :miss ->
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
        end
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
                    case recover_and_hydrate_by_message_id(user_id, msg) do
                      {:ok, hydrated_payload} -> [hydrated_payload]
                      :miss -> []
                    end
                end
              end)

            {:error, reason} ->
              Logger.warning(
                "IMAP hydrate_messages failed for client account_id=#{account_id} batch_count=#{length(batch_msgs)} reason=#{inspect(reason)}"
              )

              Enum.flat_map(batch_msgs, fn msg ->
                case recover_and_hydrate_by_message_id(user_id, msg) do
                  {:ok, hydrated_payload} -> [hydrated_payload]
                  :miss -> []
                end
              end)
          end
        end)
      end)

    {:ok, synthetic_hydrated ++ hydrated}
  end

  @doc """
  Executes an upstream IMAP mailbox move and updates each moved message's `uid`,
  `uid_validity`, and `mailbox` in PostgreSQL from the server's `COPYUID` response.
  If a message's stored `uid` is already stale on IMAP, falls back to searching by
  `Message-ID` across the account's mailboxes, moving the located message, and
  repairing its PostgreSQL UID.
  """
  @spec sync_imap_move_and_update_uids(
          Ecto.UUID.t(),
          Mail.MailAccount.t(),
          String.t(),
          String.t(),
          [map()]
        ) :: :ok
  def sync_imap_move_and_update_uids(
        user_id,
        %Mail.MailAccount{} = account,
        source_mailbox,
        dest_mailbox,
        msgs
      )
      when is_binary(user_id) and is_binary(source_mailbox) and is_binary(dest_mailbox) and
             is_list(msgs) do
    uids = msgs |> Enum.map(& &1.uid) |> Enum.filter(&(is_integer(&1) and &1 > 0)) |> Enum.uniq()

    uid_map_info =
      if uids != [] and source_mailbox != dest_mailbox do
        case Runtime.move_messages(user_id, account.id, source_mailbox, uids, dest_mailbox) do
          {:ok, %{uid_map: uid_map, uid_validity: dv}} -> {uid_map, dv}
          _ -> {%{}, nil}
        end
      else
        {%{}, nil}
      end

    {uid_map, dest_uv} = uid_map_info

    Enum.each(msgs, fn msg ->
      case Map.get(uid_map, msg.uid) do
        new_uid when is_integer(new_uid) and new_uid > 0 ->
          _ = Mail.update_message_imap_location(user_id, msg.id, dest_mailbox, new_uid, dest_uv)

        _ ->
          if is_binary(msg.message_id_header) and String.trim(msg.message_id_header) != "" do
            recover_and_move_by_message_id(user_id, account, msg, source_mailbox, dest_mailbox)
          end
      end
    end)

    :ok
  end

  @doc """
  Searches `account`'s IMAP mailboxes by `Message-ID` for `msg` and returns
  `{:ok, %{mailbox: box, uid: uid, uid_validity: uv}}` or `:miss`.
  """
  @spec locate_message_on_imap(Ecto.UUID.t(), Mail.MailAccount.t(), Message.t()) ::
          {:ok, map()} | :miss
  def locate_message_on_imap(user_id, %Mail.MailAccount{} = account, %Message{} = msg) do
    mid = (msg.message_id_header || "") |> String.trim()

    if mid == "" do
      :miss
    else
      boxes =
        [
          msg.mailbox,
          "INBOX",
          account.junk_mailbox || "Junk",
          account.archive_mailbox || "Archive",
          account.trash_mailbox || "Trash",
          account.sent_mailbox || "Sent",
          "Sent",
          "Sent Items",
          "Sent Messages",
          "INBOX.Sent",
          "[Gmail]/Sent Mail"
        ]
        |> Enum.filter(&(is_binary(&1) and String.trim(&1) != ""))
        |> Enum.uniq()

      case Runtime.find_message_by_message_id(user_id, account.id, boxes, mid) do
        {:ok, %{uid: uid, mailbox: box} = found} when is_integer(uid) and is_binary(box) ->
          {:ok, found}

        _ ->
          :miss
      end
    end
  end

  defp recover_and_move_by_message_id(user_id, account, msg, source_mailbox, dest_mailbox) do
    boxes =
      [
        source_mailbox,
        dest_mailbox,
        "INBOX",
        account.junk_mailbox || "Junk",
        account.archive_mailbox || "Archive",
        account.trash_mailbox || "Trash"
      ]
      |> Enum.filter(&(is_binary(&1) and String.trim(&1) != ""))
      |> Enum.uniq()

    case Runtime.find_message_by_message_id(
           user_id,
           account.id,
           boxes,
           msg.message_id_header
         ) do
      {:ok, %{mailbox: ^dest_mailbox, uid: found_uid, uid_validity: found_uv}}
      when is_integer(found_uid) and found_uid > 0 ->
        _ = Mail.update_message_imap_location(user_id, msg.id, dest_mailbox, found_uid, found_uv)

      {:ok, %{mailbox: found_box, uid: found_uid, uid_validity: found_uv}}
      when is_integer(found_uid) and found_uid > 0 ->
        case Runtime.move_messages(user_id, account.id, found_box, [found_uid], dest_mailbox) do
          {:ok, %{uid_validity: dv, uid_map: uid_map}} ->
            new_uid = Map.get(uid_map, found_uid, found_uid)

            _ =
              Mail.update_message_imap_location(
                user_id,
                msg.id,
                dest_mailbox,
                new_uid,
                dv || found_uv
              )

          _ ->
            :ok
        end

      _ ->
        :ok
    end
  end

  defp recover_and_hydrate_by_message_id(user_id, %Message{} = msg) do
    with %Mail.MailAccount{} = account <- Mail.get_mail_account(user_id, msg.account_id),
         {:ok, %{mailbox: found_box, uid: found_uid, uid_validity: found_uv}} <-
           locate_message_on_imap(user_id, account, msg),
         {:ok, [%{bodies: %{"BODY[]" => raw}} | _]} <-
           Runtime.hydrate_messages(
             user_id,
             account.id,
             found_box,
             [found_uid],
             ["UID", "FLAGS", "RFC822.SIZE", "INTERNALDATE", "BODY.PEEK[]"],
             45_000
           ) do
      if found_box == msg.mailbox do
        _ = Mail.update_message_imap_location(user_id, msg.id, found_box, found_uid, found_uv)
      else
        _ =
          Runtime.async_in_user_tree(user_id, fn ->
            sync_imap_move_and_update_uids(
              user_id,
              account,
              found_box,
              msg.mailbox,
              [%{id: msg.id, uid: found_uid, message_id_header: msg.message_id_header}]
            )
          end)
      end

      Logger.info(
        "Recovered IMAP body by Message-ID msg_id=#{msg.id} old_uid=#{msg.uid} found_box=#{found_box} found_uid=#{found_uid}"
      )

      {:ok, format_hydrated_payload(user_id, msg, raw)}
    else
      other ->
        Logger.warning(
          "Could not recover IMAP body by Message-ID msg_id=#{msg.id} uid=#{msg.uid} mailbox=#{inspect(msg.mailbox)} message_id_header=#{inspect(msg.message_id_header)} reason=#{inspect(other)}"
        )

        :miss
    end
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
         backfill_cap_days,
         historical_backfill?,
         gap_reconcile?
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
        inline_cids: mime.inline_cids,
        provenance: prov
      )

    manipulation_signals = Triage.detect_prompt_manipulation_signals(mime, prov)

    prov_with_links =
      prov
      |> Map.put(:prompt_manipulation_signals, manipulation_signals)
      |> then(fn p ->
        if privacy.disguised_links != [] do
          warnings =
            p.warnings ++
              Enum.map(privacy.disguised_links, fn dl ->
                "Link text claims #{dl.visible_domain} but points to #{dl.actual_domain}"
              end)

          Map.merge(p, %{
            warnings: warnings,
            trust_level: "suspicious",
            disguised_links: privacy.disguised_links
          })
        else
          Map.put(p, :disguised_links, [])
        end
      end)

    age_seconds = DateTime.diff(DateTime.utc_now(), true_date, :second)

    exceeds_backfill_cap? =
      is_integer(backfill_cap_days) and backfill_cap_days > 0 and
        age_seconds > backfill_cap_days * 86_400

    prefer_on_device_backfill? =
      Application.get_env(:cennad, :prefer_on_device_backfill, true) and
        (historical_backfill? or (gap_reconcile? and age_seconds > 6 * 3_600))

    triage_outcome =
      cond do
        prefer_on_device_backfill? ->
          Triage.evaluate_backfill_capped_message(
            user_id,
            mime,
            prov_with_links,
            privacy,
            backfill_cap_days,
            prefer_on_device: true
          )

        exceeds_backfill_cap? ->
          Triage.evaluate_backfill_capped_message(
            user_id,
            mime,
            prov_with_links,
            privacy,
            backfill_cap_days
          )

        true ->
          Triage.evaluate_message(
            user_id,
            mime,
            prov_with_links,
            privacy,
            ai_cfg,
            account_context: Mail.MailAccount.formatted_triage_context(account)
          )
      end

    now = DateTime.utc_now()
    age_seconds = DateTime.diff(now, true_date, :second)

    {triage_attrs, move_to_junk?, notify_policy} =
      case triage_outcome do
        {:ok, verdict} ->
          stale_urgent? =
            if verdict.category_slug == "personal",
              do: age_seconds > 7 * 86_400,
              else: age_seconds > 86_400

          effective_prio =
            if verdict.priority == "urgent" and stale_urgent?,
              do: "normal",
              else: verdict.priority

          {%{
             category_id: verdict.category_id,
             priority: effective_prio,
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

    {effective_mailbox, effective_uid, effective_uid_validity} =
      if allow_move_to_junk? and move_to_junk? and mailbox == "INBOX" do
        case Runtime.move_messages(user_id, account.id, "INBOX", [uid], account.junk_mailbox) do
          {:ok, %{uid_validity: dv, uid_map: uid_map}} ->
            {account.junk_mailbox, Map.get(uid_map, uid, uid), dv || uid_validity}

          _ ->
            {mailbox, uid, uid_validity}
        end
      else
        {mailbox, uid, uid_validity}
      end

    msg_attrs =
      Map.merge(
        %{
          account_id: account.id,
          mailbox: effective_mailbox,
          uid: effective_uid,
          uid_validity: effective_uid_validity,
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

      if msg.triage_status == "pending" and msg.ai_model != "unconfigured" and enqueue_retry? and
           not historical_backfill? do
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
    else
      {:error, %Ecto.Changeset{} = cs} ->
        Logger.error(
          "Ingest upsert failed account_id=#{account.id} uid=#{uid} fields=#{inspect(Keyword.keys(cs.errors))}"
        )

        {:error, cs}

      {:error, reason} ->
        Logger.error(
          "Ingest upsert failed account_id=#{account.id} uid=#{uid} reason=#{inspect(reason)}"
        )

        {:error, reason}
    end
  end

  defp format_hydrated_payload(user_id, msg, raw) do
    mime = MIME.parse(raw)

    privacy =
      TrackerInspector.inspect_and_sanitize(mime.html_raw,
        user_id: user_id,
        sender_domain: mime.envelope.from_domain,
        inline_cids: mime.inline_cids,
        provenance: msg.provenance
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
      "delivered_to" => Map.get(env, :delivered_to, []),
      "return_path" => env.return_path,
      "date_raw" => env.date_raw,
      "preview" => env.preview,
      "in_reply_to" => Map.get(env, :in_reply_to)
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
         backfill_cap_days,
         historical_backfill?,
         gap_reconcile? \\ false
       ) do
    fetched_list
    |> Enum.filter(&is_integer(&1[:uid]))
    |> Task.async_stream(
      fn fetched ->
        Process.flag(:sensitive, true)
        raw = get_in(fetched, [:bodies, "BODY[]"]) || ""

        try do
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
            backfill_cap_days,
            historical_backfill?,
            gap_reconcile?
          )
        rescue
          exception ->
            Logger.error(
              "Ingest failed for account_id=#{account.id} uid=#{fetched.uid} error=#{inspect(exception.__struct__)}"
            )

            {:error, exception.__struct__}
        catch
          kind, _reason ->
            Logger.error(
              "Ingest terminated for account_id=#{account.id} uid=#{fetched.uid} kind=#{inspect(kind)}"
            )

            {:error, kind}
        end
      end,
      max_concurrency: 3,
      timeout: 60_000,
      on_timeout: :kill_task
    )
    |> Enum.flat_map(fn
      {:ok, {:ok, msg}} ->
        [msg]

      {:exit, reason} ->
        Logger.warning(
          "Ingest task exited abnormally account_id=#{account.id} reason=#{inspect(reason)}"
        )

        []

      _ ->
        []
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

            {recent_missing, older_missing} =
              partition_backfill_uids(client, missing_desc, now, cap_days)

            # Phase A: Inside the AI classification window (newest-first, full body for triage & tracker scan)
            phase_a_chunks = Enum.chunk_every(recent_missing, 8)
            phase_a_last_idx = max(length(phase_a_chunks) - 1, 0)

            {final_client, total_synced} =
              phase_a_chunks
              |> Enum.with_index()
              |> Enum.reduce({client, 0}, fn {uid_batch, idx}, {cur_client, count} ->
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
                        cap_days,
                        true
                      )

                    new_count = count + length(saved)

                    if rem(idx, 2) == 0 or idx == phase_a_last_idx do
                      remaining = max(total_missing - new_count, 0)

                      _ =
                        Mail.set_account_backfill_state(
                          user_id,
                          account.id,
                          "running",
                          remaining
                        )
                    end

                    {next_client, new_count}

                  {:error, _} ->
                    {cur_client, count}
                end
              end)

            # Phase B: Outside the AI age cap — headers-only fetch in batches of 100 (zero attachment/body transfer)
            {final_client, total_synced} =
              older_missing
              |> Enum.chunk_every(100)
              |> Enum.reduce({final_client, total_synced}, fn uid_batch, {cur_client, count} ->
                case Cennad.IMAP.Client.uid_fetch(
                       cur_client,
                       uid_batch,
                       ["UID", "FLAGS", "RFC822.SIZE", "INTERNALDATE", "BODY.PEEK[HEADER]"]
                     ) do
                  {:ok, next_client, fetched_list} ->
                    saved_count =
                      fetched_list
                      |> Enum.filter(&is_integer(&1[:uid]))
                      |> Enum.count(fn fetched ->
                        try do
                          match?(
                            {:ok, _},
                            ingest_headers_only_capped_message(
                              user_id,
                              account,
                              "INBOX",
                              uid_val,
                              fetched,
                              cap_days
                            )
                          )
                        rescue
                          exception ->
                            Logger.error(
                              "Headers-only backfill failed for account_id=#{account.id} uid=#{fetched.uid} error=#{inspect(exception.__struct__)}"
                            )

                            false
                        catch
                          kind, _reason ->
                            Logger.error(
                              "Headers-only backfill terminated for account_id=#{account.id} uid=#{fetched.uid} kind=#{inspect(kind)}"
                            )

                            false
                        end
                      end)

                    new_count = count + saved_count
                    remaining = max(total_missing - new_count, 0)

                    _ =
                      Mail.set_account_backfill_state(
                        user_id,
                        account.id,
                        "running",
                        remaining
                      )

                    if saved_count > 0 do
                      Phoenix.PubSub.broadcast(
                        Cennad.PubSub,
                        Runtime.user_topic(user_id),
                        {:sync_required, %{user_id: user_id, reason: "backfill_batch"}}
                      )
                    end

                    {next_client, new_count}

                  {:error, _} ->
                    {cur_client, count}
                end
              end)

            _ = final_client

            if Application.get_env(:cennad, :auto_sync_secondary_folders, true) do
              _ = sync_account_secondary_folders(user_id, account, limit: 100, broadcast: false)
            end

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
  Synchronizes the latest messages (up to `limit`, default 50) from non-INBOX folders
  (`"sent"`, `"archive"`, `"trash"`, `"junk"`, or `"all"`) across all active mail accounts
  for `user_id`.
  """
  @spec sync_mailbox_folder(Ecto.UUID.t(), String.t(), pos_integer()) :: {:ok, non_neg_integer()}
  def sync_mailbox_folder(user_id, folder_role, limit \\ 50)

  def sync_mailbox_folder(user_id, "all", limit) when is_binary(user_id) do
    accounts = Mail.list_mail_accounts(user_id) |> Enum.filter(&(&1.status == "active"))

    total =
      Enum.reduce(accounts, 0, fn account, acc ->
        {:ok, delta} =
          sync_account_secondary_folders(user_id, account, limit: limit, broadcast: false)

        acc + delta
      end)

    if total > 0 do
      Phoenix.PubSub.broadcast(
        Cennad.PubSub,
        Runtime.user_topic(user_id),
        {:sync_required, %{user_id: user_id, reason: "folders_synced"}}
      )
    end

    {:ok, total}
  end

  def sync_mailbox_folder(user_id, folder_role, limit)
      when is_binary(user_id) and folder_role in ["sent", "archive", "trash", "junk"] do
    accounts = Mail.list_mail_accounts(user_id) |> Enum.filter(&(&1.status == "active"))

    total =
      Enum.reduce(accounts, 0, fn account, acc ->
        mailbox_name = folder_mailbox_name(account, folder_role)
        acc + sync_single_account_folder(user_id, account, folder_role, mailbox_name, limit)
      end)

    if total > 0 do
      Phoenix.PubSub.broadcast(
        Cennad.PubSub,
        Runtime.user_topic(user_id),
        {:sync_required, %{user_id: user_id, reason: "folder_synced"}}
      )
    end

    {:ok, total}
  end

  @doc """
  Synchronizes recent messages, external expunges, and flag changes across `account`'s
  secondary folders (`Sent`, `Archive`, `Trash`, and `Junk`) over a single read-only IMAP
  connection (`EXAMINE`).
  """
  @spec sync_account_secondary_folders(Ecto.UUID.t(), Mail.MailAccount.t(), keyword()) ::
          {:ok, non_neg_integer()}
  def sync_account_secondary_folders(user_id, %Mail.MailAccount{} = account, opts \\ [])
      when is_binary(user_id) do
    Process.flag(:sensitive, true)
    limit = Keyword.get(opts, :limit, 50)
    broadcast? = Keyword.get(opts, :broadcast, true)
    creds = account.encrypted_credentials || %{}
    transport = Application.get_env(:cennad, :imap_transport, Cennad.IMAP.Transport.SSL)

    folder_specs =
      ["sent", "archive", "trash", "junk"]
      |> Enum.map(fn role -> {role, folder_mailbox_name(account, role)} end)
      |> Enum.filter(fn {_role, name} ->
        is_binary(name) and String.trim(name) != "" and String.downcase(name) != "inbox"
      end)
      |> Enum.uniq_by(fn {_role, name} -> name end)

    quarantine_cat = Mail.get_category_by_slug(user_id, "quarantine")

    total =
      with {:ok, client} <-
             Cennad.IMAP.Client.connect(
               host: account.imap_host,
               port: account.imap_port,
               transport: transport,
               timeout: 20_000
             ) do
        try do
          with {:ok, client} <-
                 Cennad.IMAP.Client.login(client, creds["username"], creds["password"]) do
            {_final_client, count} =
              Enum.reduce_while(folder_specs, {client, 0}, fn {role, mailbox_name},
                                                              {cur_cli, acc_cnt} ->
                case sync_folder_on_client(
                       cur_cli,
                       user_id,
                       account,
                       role,
                       mailbox_name,
                       limit,
                       quarantine_cat
                     ) do
                  {:ok, next_cli, delta} ->
                    {:cont, {next_cli, acc_cnt + delta}}

                  {:skip, next_cli} ->
                    {:cont, {next_cli, acc_cnt}}

                  {:error, _reason} ->
                    {:halt, {cur_cli, acc_cnt}}
                end
              end)

            count
          else
            _ -> 0
          end
        after
          Cennad.IMAP.Client.close(client)
        end
      else
        _ -> 0
      end

    if total > 0 and broadcast? do
      Phoenix.PubSub.broadcast(
        Cennad.PubSub,
        Runtime.user_topic(user_id),
        {:sync_required, %{user_id: user_id, reason: "folders_synced"}}
      )
    end

    {:ok, total}
  end

  defp folder_mailbox_name(account, "sent"), do: account.sent_mailbox || "Sent"
  defp folder_mailbox_name(account, "archive"), do: account.archive_mailbox || "Archive"
  defp folder_mailbox_name(account, "trash"), do: account.trash_mailbox || "Trash"
  defp folder_mailbox_name(account, "junk"), do: account.junk_mailbox || "Junk"

  @doc """
  Enqueues durable, verified expunge jobs across all active mail accounts for `user_id`
  to empty every configured Trash (`Bin`) folder over upstream IMAP.
  """
  @spec empty_trash_mailboxes(Ecto.UUID.t()) :: :ok
  def empty_trash_mailboxes(user_id) when is_binary(user_id) do
    accounts = Mail.list_mail_accounts(user_id) |> Enum.filter(&(&1.status == "active"))

    Enum.each(accounts, fn account ->
      ImapExpungeWorker.dispatch_empty_trash(user_id, account.id)
    end)

    :ok
  end

  @doc """
  Expunges all non-protected UIDs currently in `account`'s configured Trash (`Bin`) folder
  over upstream IMAP and verifies in-session (`NOOP` + `UID SEARCH UID`) that every targeted
  UID was removed.

  Messages currently active in Trash in Cennad's database (`deleted_at IS NULL`) are excluded
  so delayed retries never wipe newly trashed items. Missing Trash folders return `{:ok, ...}`
  with `expunged_uids: []`.
  """
  @spec empty_account_trash_verified(Ecto.UUID.t(), Mail.MailAccount.t()) ::
          {:ok,
           %{
             mailbox: String.t(),
             uid_validity: pos_integer() | nil,
             expunged_uids: [pos_integer()]
           }}
          | {:error, term()}
  def empty_account_trash_verified(user_id, %Mail.MailAccount{} = account)
      when is_binary(user_id) do
    Process.flag(:sensitive, true)
    creds = account.encrypted_credentials || %{}
    transport = Application.get_env(:cennad, :imap_transport, Cennad.IMAP.Transport.SSL)
    trash_mailbox = account.trash_mailbox || "Trash"

    with {:ok, client} <-
           Cennad.IMAP.Client.connect(
             host: account.imap_host,
             port: account.imap_port,
             transport: transport,
             timeout: 20_000
           ) do
      try do
        with {:ok, client} <-
               Cennad.IMAP.Client.login(client, creds["username"], creds["password"]) do
          case Cennad.IMAP.Client.select(client, trash_mailbox) do
            {:ok, client, info} ->
              live_uv = info.uid_validity

              case Cennad.IMAP.Client.uid_search(client, "ALL") do
                {:ok, client, all_uids} ->
                  protected_uids =
                    active_mailbox_uids(user_id, account.id, trash_mailbox, live_uv)

                  target_uids =
                    all_uids
                    |> Enum.filter(&(is_integer(&1) and &1 > 0))
                    |> Enum.reject(&MapSet.member?(protected_uids, &1))
                    |> Enum.uniq()
                    |> Enum.sort()

                  if target_uids == [] do
                    {:ok, %{mailbox: trash_mailbox, uid_validity: live_uv, expunged_uids: []}}
                  else
                    expunge_and_verify_selected(
                      client,
                      target_uids,
                      trash_mailbox,
                      live_uv,
                      account.id
                    )
                  end

                {:error, reason} ->
                  {:error, reason}
              end

            {:error, {:imap_command_failed, :no, text}} ->
              if mailbox_nonexistent_error?(text) do
                {:ok, %{mailbox: trash_mailbox, uid_validity: nil, expunged_uids: []}}
              else
                {:error, {:imap_command_failed, :no, text}}
              end

            {:error, reason} ->
              {:error, reason}
          end
        end
      after
        Cennad.IMAP.Client.close(client)
      end
    end
  end

  @doc """
  Expunges specific `uids` from `mailbox` over upstream IMAP and verifies in-session that none
  of the targeted UIDs survive. Respects `UIDVALIDITY` checks, preserves any still-active
  messages (`deleted_at IS NULL`), and optionally sweeps soft-deleted Trash UIDs matching
  `live_uv` (`include_soft_deleted_trash: true`).
  """
  @spec expunge_account_uids_verified(
          Ecto.UUID.t(),
          Mail.MailAccount.t(),
          String.t(),
          [pos_integer()],
          keyword()
        ) ::
          {:ok,
           %{
             mailbox: String.t(),
             uid_validity: pos_integer() | nil,
             expunged_uids: [pos_integer()]
           }}
          | {:error, term()}
  def expunge_account_uids_verified(
        user_id,
        %Mail.MailAccount{} = account,
        mailbox,
        uids,
        opts \\ []
      )
      when is_binary(user_id) and is_binary(mailbox) and is_list(uids) do
    Process.flag(:sensitive, true)
    expected_uv = Keyword.get(opts, :uid_validity)
    include_soft_deleted_trash? = Keyword.get(opts, :include_soft_deleted_trash, false)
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
               Cennad.IMAP.Client.login(client, creds["username"], creds["password"]) do
          case Cennad.IMAP.Client.select(client, mailbox) do
            {:ok, client, info} ->
              live_uv = info.uid_validity

              if is_integer(expected_uv) and expected_uv > 0 and is_integer(live_uv) and
                   live_uv > 0 and expected_uv != live_uv do
                {:ok, %{mailbox: mailbox, uid_validity: live_uv, expunged_uids: []}}
              else
                protected_uids = active_mailbox_uids(user_id, account.id, mailbox, live_uv)

                extra_trash_uids =
                  if include_soft_deleted_trash? and is_integer(live_uv) and live_uv > 0 do
                    soft_deleted_mailbox_uids(user_id, account.id, mailbox, live_uv)
                  else
                    MapSet.new()
                  end

                candidate_uids =
                  uids
                  |> Enum.filter(&(is_integer(&1) and &1 > 0))
                  |> MapSet.new()
                  |> MapSet.union(extra_trash_uids)
                  |> MapSet.difference(protected_uids)
                  |> MapSet.to_list()
                  |> Enum.sort()

                if candidate_uids == [] do
                  {:ok, %{mailbox: mailbox, uid_validity: live_uv, expunged_uids: []}}
                else
                  case find_present_uids(client, candidate_uids) do
                    {:ok, _client, []} ->
                      {:ok, %{mailbox: mailbox, uid_validity: live_uv, expunged_uids: []}}

                    {:ok, client, present_uids} ->
                      expunge_and_verify_selected(
                        client,
                        present_uids,
                        mailbox,
                        live_uv,
                        account.id
                      )

                    {:error, reason} ->
                      {:error, reason}
                  end
                end
              end

            {:error, {:imap_command_failed, :no, text}} ->
              if mailbox_nonexistent_error?(text) do
                {:ok, %{mailbox: mailbox, uid_validity: nil, expunged_uids: []}}
              else
                {:error, {:imap_command_failed, :no, text}}
              end

            {:error, reason} ->
              {:error, reason}
          end
        end
      after
        Cennad.IMAP.Client.close(client)
      end
    end
  end

  defp expunge_and_verify_selected(client, target_uids, mailbox, live_uv, account_id) do
    expunge_res =
      target_uids
      |> Enum.chunk_every(200)
      |> Enum.reduce_while({:ok, client}, fn uid_chunk, {:ok, cli} ->
        case Cennad.IMAP.Client.uid_expunge(cli, uid_chunk) do
          {:ok, next_cli} -> {:cont, {:ok, next_cli}}
          {:error, reason} -> {:halt, {:error, reason}}
        end
      end)

    with {:ok, client} <- expunge_res,
         {:ok, client} <- Cennad.IMAP.Client.noop(client),
         {:ok, _client, still_present} <- find_present_uids(client, target_uids) do
      if still_present == [] do
        {:ok, %{mailbox: mailbox, uid_validity: live_uv, expunged_uids: target_uids}}
      else
        Logger.warning(
          "IMAP expunge verification found surviving UIDs account=#{account_id} mailbox=#{mailbox} remaining=#{length(still_present)}"
        )

        {:error, {:expunge_unverified, length(still_present)}}
      end
    end
  end

  defp find_present_uids(client, target_uids) do
    wanted = MapSet.new(target_uids)

    target_uids
    |> Enum.chunk_every(200)
    |> Enum.reduce_while({:ok, client, []}, fn chunk, {:ok, cli, acc} ->
      uid_list = Enum.map_join(chunk, ",", &Integer.to_string/1)

      case Cennad.IMAP.Client.uid_search(cli, "UID #{uid_list}") do
        {:ok, next_cli, found} ->
          matched = Enum.filter(found, &MapSet.member?(wanted, &1))
          {:cont, {:ok, next_cli, acc ++ matched}}

        {:error, reason} ->
          {:halt, {:error, reason}}
      end
    end)
    |> case do
      {:ok, final_cli, found} -> {:ok, final_cli, found |> Enum.uniq() |> Enum.sort()}
      {:error, reason} -> {:error, reason}
    end
  end

  defp active_mailbox_uids(user_id, account_id, mailbox, live_uv) do
    {:ok, uids} =
      Repo.with_tenant(user_id, fn ->
        base =
          from(m in Message,
            where:
              m.account_id == ^account_id and m.mailbox == ^mailbox and
                is_nil(m.deleted_at) and m.uid > 0,
            select: m.uid
          )

        query =
          if is_integer(live_uv) and live_uv > 0 do
            from(m in base, where: m.uid_validity == ^live_uv or m.uid_validity == 0)
          else
            base
          end

        Repo.all(query, user_id: user_id)
      end)

    MapSet.new(uids)
  end

  defp soft_deleted_mailbox_uids(user_id, account_id, mailbox, live_uv)
       when is_integer(live_uv) and live_uv > 0 do
    {:ok, uids} =
      Repo.with_tenant(user_id, fn ->
        from(m in Message,
          where:
            m.account_id == ^account_id and m.mailbox == ^mailbox and
              not is_nil(m.deleted_at) and m.uid > 0 and m.uid_validity == ^live_uv,
          select: m.uid
        )
        |> Repo.all(user_id: user_id)
      end)

    MapSet.new(uids)
  end

  defp soft_deleted_mailbox_uids(_user_id, _account_id, _mailbox, _live_uv), do: MapSet.new()

  defp mailbox_nonexistent_error?(text) when is_binary(text) do
    Regex.match?(
      ~r/nonexistent|doesn't exist|does not exist|no such mailbox|unknown mailbox|not found/i,
      text
    )
  end

  defp mailbox_nonexistent_error?(_), do: false

  defp sync_single_account_folder(user_id, account, role, mailbox_name, limit) do
    Process.flag(:sensitive, true)
    creds = account.encrypted_credentials || %{}
    transport = Application.get_env(:cennad, :imap_transport, Cennad.IMAP.Transport.SSL)

    quarantine_cat =
      if role == "junk", do: Mail.get_category_by_slug(user_id, "quarantine"), else: nil

    with {:ok, client} <-
           Cennad.IMAP.Client.connect(
             host: account.imap_host,
             port: account.imap_port,
             transport: transport,
             timeout: 20_000
           ) do
      try do
        with {:ok, client} <-
               Cennad.IMAP.Client.login(client, creds["username"], creds["password"]) do
          case sync_folder_on_client(
                 client,
                 user_id,
                 account,
                 role,
                 mailbox_name,
                 limit,
                 quarantine_cat
               ) do
            {:ok, _next_cli, count} -> count
            _ -> 0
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

  defp sync_folder_on_client(client, user_id, account, role, mailbox_name, limit, quarantine_cat) do
    case Cennad.IMAP.Client.examine(client, mailbox_name) do
      {:ok, client, info} ->
        case Cennad.IMAP.Client.uid_search(client, "ALL") do
          {:ok, client, all_uids} ->
            uid_val = info.uid_validity || 1
            all_uid_set = MapSet.new(all_uids)

            {:ok, existing_msgs} =
              Repo.with_tenant(user_id, fn ->
                from(m in Message,
                  where:
                    m.account_id == ^account.id and m.mailbox == ^mailbox_name and
                      is_nil(m.deleted_at) and m.uid > 0,
                  order_by: [desc: m.uid]
                )
                |> Repo.all(user_id: user_id)
              end)

            existing_uids = existing_msgs |> Enum.map(& &1.uid) |> MapSet.new()

            soft_deleted_uids =
              soft_deleted_mailbox_uids(user_id, account.id, mailbox_name, uid_val)

            target_uids =
              all_uids
              |> Enum.sort(:desc)
              |> Enum.take(limit)
              |> Enum.reject(
                &(MapSet.member?(existing_uids, &1) or MapSet.member?(soft_deleted_uids, &1))
              )

            if role == "trash" do
              lingering =
                soft_deleted_uids
                |> Enum.filter(&MapSet.member?(all_uid_set, &1))
                |> Enum.sort()

              if lingering != [] do
                _ =
                  ImapExpungeWorker.enqueue_expunge_uids(
                    user_id,
                    account.id,
                    mailbox_name,
                    lingering,
                    uid_validity: uid_val,
                    schedule_verify: false
                  )
              end
            end

            {client, new_synced} =
              Enum.reduce(Enum.chunk_every(target_uids, 25), {client, 0}, fn uid_batch,
                                                                             {cur_cli, synced_acc} ->
                case Cennad.IMAP.Client.uid_fetch(
                       cur_cli,
                       uid_batch,
                       ["UID", "FLAGS", "RFC822.SIZE", "INTERNALDATE", "BODY.PEEK[HEADER]"]
                     ) do
                  {:ok, next_cli, fetched_list} ->
                    added =
                      Enum.count(fetched_list, fn fetched ->
                        raw_hdr = get_in(fetched, [:bodies, "BODY[HEADER]"]) || ""

                        ingest_folder_message_without_ai(
                          user_id,
                          account,
                          role,
                          mailbox_name,
                          uid_val,
                          fetched,
                          raw_hdr <> "\r\n\r\n",
                          quarantine_cat
                        )
                      end)

                    {next_cli, synced_acc + added}

                  _ ->
                    {cur_cli, synced_acc}
                end
              end)

            # Reconcile disappeared UIDs and flag updates on newest cached messages in this folder
            expunged_count =
              existing_msgs
              |> Enum.reject(&MapSet.member?(all_uid_set, &1.uid))
              |> Enum.count(fn msg ->
                match?({:ok, _}, Mail.soft_delete_message(user_id, msg))
              end)

            recent_check_msgs =
              existing_msgs
              |> Enum.filter(&MapSet.member?(all_uid_set, &1.uid))
              |> Enum.take(50)

            {client, flag_updates} =
              if recent_check_msgs != [] do
                by_uid = Map.new(recent_check_msgs, &{&1.uid, &1})

                case Cennad.IMAP.Client.uid_fetch(
                       client,
                       Enum.map(recent_check_msgs, & &1.uid),
                       ["UID", "FLAGS"]
                     ) do
                  {:ok, next_cli, fetched_flags} ->
                    updated =
                      Enum.count(fetched_flags, fn f ->
                        with uid when is_integer(uid) <- f[:uid],
                             msg when not is_nil(msg) <- Map.get(by_uid, uid),
                             flags when is_list(flags) <- f[:flags],
                             true <- MapSet.new(flags) != MapSet.new(msg.flags || []) do
                          match?(
                            {:ok, _},
                            Mail.update_message_by_id(user_id, msg.id, %{flags: flags})
                          )
                        else
                          _ -> false
                        end
                      end)

                    {next_cli, updated}

                  _ ->
                    {client, 0}
                end
              else
                {client, 0}
              end

            {:ok, client, new_synced + expunged_count + flag_updates}

          {:error, reason} ->
            {:error, reason}
        end

      {:error, {:imap_command_failed, status, _text}} when status in [:no, :bad] ->
        {:skip, client}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp ingest_folder_message_without_ai(
         user_id,
         account,
         role,
         mailbox_name,
         uid_val,
         fetched,
         raw,
         quarantine_cat
       ) do
    uid = fetched.uid
    mime = MIME.parse(raw)
    prov = Provenance.analyze(mime)
    sent_box = account.sent_mailbox || "Sent"

    is_sent_folder? =
      role == "sent" or mailbox_name == sent_box or String.downcase(mailbox_name) == "sent"

    if is_sent_folder? do
      for entry <- (mime.envelope.to || []) ++ (mime.envelope.cc || []),
          is_binary(entry.address) and entry.address != "" and
            not Triage.automated_sender_address?(entry.address) do
        _ = Mail.trust_contact(user_id, entry.address, "sent")
      end
    end

    prov =
      if is_sent_folder? and prov.trust_level == "caution" and prov.auth.spf == "none" and
           prov.auth.dkim == "none" and prov.auth.dmarc == "none" do
        %{prov | trust_level: "sent"}
      else
        prov
      end

    privacy =
      TrackerInspector.inspect_and_sanitize(mime.html_raw,
        user_id: user_id,
        sender_domain: mime.envelope.from_domain,
        inline_cids: mime.inline_cids,
        provenance: prov
      )

    true_date =
      MIME.parse_email_datetime(
        Map.get(fetched, :internal_date_raw),
        mime.envelope.date_raw
      )

    msg_id_hdr = mime.envelope.message_id

    existing_synthetic =
      if is_binary(msg_id_hdr) and msg_id_hdr != "" do
        {:ok, found} =
          Repo.with_tenant(user_id, fn ->
            from(m in Message,
              where:
                m.account_id == ^account.id and m.mailbox == ^mailbox_name and m.uid < 0 and
                  m.message_id_header == ^msg_id_hdr,
              limit: 1
            )
            |> Repo.one(user_id: user_id)
          end)

        found
      else
        nil
      end

    if existing_synthetic do
      match?(
        {:ok, _},
        Mail.update_message_by_id(user_id, existing_synthetic.id, %{
          uid: uid,
          uid_validity: uid_val,
          flags: Map.get(fetched, :flags, ["\\Seen"]),
          internal_date: true_date,
          size_bytes: Map.get(fetched, :size_bytes, byte_size(raw))
        })
      )
    else
      junk_box = account.junk_mailbox || "Junk"
      is_junk_folder? = role == "junk" or mailbox_name == junk_box

      {cat_id, prio, spam_score, ai_model, ai_reason} =
        if is_junk_folder? and quarantine_cat do
          {quarantine_cat.id, "low", 1.0, "server_junk", "Filtered into server Junk folder"}
        else
          {nil, "normal", 0.0, "folder_sync", nil}
        end

      attrs = %{
        account_id: account.id,
        mailbox: mailbox_name,
        uid: uid,
        uid_validity: uid_val,
        message_id_header: msg_id_hdr,
        thread_key: mime.envelope.thread_key,
        flags: Map.get(fetched, :flags, if(is_sent_folder?, do: ["\\Seen"], else: [])),
        internal_date: true_date,
        size_bytes: Map.get(fetched, :size_bytes, byte_size(raw)),
        has_attachments: mime.has_attachments,
        encrypted_envelope: stringify_envelope(mime.envelope),
        provenance: stringify_map(prov),
        tracker_count: length(privacy.detections),
        unsubscribe_info: stringify_map(prov.unsubscribe),
        category_id: cat_id,
        priority: prio,
        spam_score: spam_score,
        triage_status: "triaged",
        ai_model: ai_model,
        ai_reasoning_encrypted: ai_reason
      }

      match?({:ok, _}, Mail.upsert_message_metadata(user_id, attrs))
    end
  end

  @doc """
  Searches active IMAP accounts directly on the mail server (`UID SEARCH`) for messages
  matching `query` across target mailboxes (`INBOX`, `Archive`, `Sent`, and `Junk` when
  `mailbox: "all"`), falling back to header-index search if full-body `TEXT` search times out,
  and fetching headers-only metadata for newly discovered UIDs so clients can immediately hydrate
  them on tap.
  """
  @spec search_messages_remote(Ecto.UUID.t(), String.t(), keyword()) :: {:ok, [Message.t()]}
  def search_messages_remote(user_id, query, opts \\ []) when is_binary(user_id) do
    clean_query = query |> to_string() |> String.trim()
    limit = opts |> Keyword.get(:limit, 40) |> max(1) |> min(50)
    mailbox_role = Keyword.get(opts, :mailbox, "all")

    cond do
      clean_query == "" or byte_size(clean_query) > 200 ->
        {:ok, []}

      String.contains?(clean_query, ["\r", "\n", <<0>>]) ->
        {:ok, []}

      true ->
        accounts = Mail.list_mail_accounts(user_id) |> Enum.filter(&(&1.status == "active"))
        text_criteria = build_imap_text_search_criteria(clean_query)
        header_criteria = build_imap_header_search_criteria(clean_query)

        cats = %{
          personal: Mail.get_category_by_slug(user_id, "personal"),
          quarantine: Mail.get_category_by_slug(user_id, "quarantine")
        }

        results =
          accounts
          |> Task.async_stream(
            fn account ->
              search_single_account_imap(
                user_id,
                account,
                mailbox_role,
                text_criteria,
                header_criteria,
                limit,
                cats
              )
            end,
            max_concurrency: 4,
            timeout: 35_000,
            on_timeout: :kill_task
          )
          |> Enum.flat_map(fn
            {:ok, msgs} when is_list(msgs) ->
              msgs

            {:exit, :timeout} ->
              Logger.warning(
                "IMAP remote search timed out after 35s for mailbox_role=#{mailbox_role}"
              )

              []

            _ ->
              []
          end)
          |> Enum.uniq_by(& &1.id)
          |> Enum.sort_by(
            fn msg ->
              case msg.internal_date do
                %DateTime{} = dt -> DateTime.to_unix(dt, :microsecond)
                _ -> 0
              end
            end,
            :desc
          )
          |> Enum.take(limit)

        {:ok, results}
    end
  end

  defp build_imap_text_search_criteria(clean_query) do
    clean_query
    |> String.split(~r/\s+/, trim: true)
    |> Enum.take(6)
    |> Enum.map(&"TEXT #{Cennad.IMAP.Wire.quote_astring(&1)}")
    |> Enum.join(" ")
  end

  defp build_imap_header_search_criteria(clean_query) do
    clean_query
    |> String.split(~r/\s+/, trim: true)
    |> Enum.take(6)
    |> Enum.map(fn term ->
      q = Cennad.IMAP.Wire.quote_astring(term)
      "OR SUBJECT #{q} OR FROM #{q} TO #{q}"
    end)
    |> Enum.join(" ")
  end

  defp target_search_mailboxes(account, "all") do
    [
      "INBOX",
      account.archive_mailbox || "Archive",
      account.sent_mailbox || "Sent",
      account.junk_mailbox || "Junk"
    ]
    |> Enum.filter(&(is_binary(&1) and String.trim(&1) != ""))
    |> Enum.uniq()
  end

  defp target_search_mailboxes(account, "sent"), do: [account.sent_mailbox || "Sent"]
  defp target_search_mailboxes(account, "archive"), do: [account.archive_mailbox || "Archive"]
  defp target_search_mailboxes(account, "trash"), do: [account.trash_mailbox || "Trash"]
  defp target_search_mailboxes(account, "junk"), do: [account.junk_mailbox || "Junk"]
  defp target_search_mailboxes(_account, _), do: ["INBOX"]

  defp connect_search_client(account) do
    creds = account.encrypted_credentials || %{}
    transport = Application.get_env(:cennad, :imap_transport, Cennad.IMAP.Transport.SSL)

    with {:ok, client} <-
           Cennad.IMAP.Client.connect(
             host: account.imap_host,
             port: account.imap_port,
             transport: transport,
             timeout: 30_000
           ) do
      case Cennad.IMAP.Client.login(client, creds["username"], creds["password"]) do
        {:ok, authed} ->
          {:ok, authed}

        {:error, reason} ->
          Cennad.IMAP.Client.close(client)
          {:error, reason}
      end
    end
  end

  defp search_single_account_imap(
         user_id,
         account,
         mailbox_role,
         text_criteria,
         header_criteria,
         limit,
         personal_cat
       ) do
    Process.flag(:sensitive, true)
    mailboxes = target_search_mailboxes(account, mailbox_role)

    case connect_search_client(account) do
      {:ok, initial_client} ->
        {final_client, collected} =
          try do
            Enum.reduce(mailboxes, {initial_client, []}, fn mailbox_name, {cur_client, acc} ->
              search_mailbox_with_retry(
                cur_client,
                user_id,
                account,
                mailbox_name,
                text_criteria,
                header_criteria,
                limit,
                personal_cat,
                acc
              )
            end)
          after
            :ok
          end

        if final_client, do: Cennad.IMAP.Client.close(final_client)
        collected

      {:error, reason} ->
        Logger.warning(
          "IMAP remote search connection/login failed account_id=#{account.id} reason=#{inspect(reason)}"
        )

        []
    end
  end

  defp search_mailbox_with_retry(
         nil,
         user_id,
         account,
         mailbox_name,
         text_criteria,
         header_criteria,
         limit,
         personal_cat,
         acc
       ) do
    case connect_search_client(account) do
      {:ok, reconnected} ->
        search_mailbox_with_retry(
          reconnected,
          user_id,
          account,
          mailbox_name,
          text_criteria,
          header_criteria,
          limit,
          personal_cat,
          acc
        )

      {:error, _} ->
        {nil, acc}
    end
  end

  defp search_mailbox_with_retry(
         client,
         user_id,
         account,
         mailbox_name,
         text_criteria,
         header_criteria,
         limit,
         personal_cat,
         acc
       ) do
    case Cennad.IMAP.Client.examine(client, mailbox_name) do
      {:ok, client, info} ->
        search_examined_mailbox(
          client,
          user_id,
          account,
          mailbox_name,
          info.uid_validity || 1,
          text_criteria,
          header_criteria,
          limit,
          personal_cat,
          acc
        )

      {:error, reason} ->
        Logger.debug(
          "IMAP search skipping unavailable mailbox=#{mailbox_name} reason=#{inspect(reason)}"
        )

        Cennad.IMAP.Client.close(client)
        {nil, acc}
    end
  end

  defp search_examined_mailbox(
         client,
         user_id,
         account,
         mailbox_name,
         uid_val,
         text_criteria,
         header_criteria,
         limit,
         personal_cat,
         acc
       ) do
    case Cennad.IMAP.Client.uid_search(client, text_criteria) do
      {:ok, client, matched_uids} ->
        fetch_and_persist_search_uids(
          client,
          user_id,
          account,
          mailbox_name,
          uid_val,
          matched_uids,
          limit,
          personal_cat,
          acc
        )

      {:error, reason} ->
        Logger.warning(
          "IMAP TEXT search failed account_id=#{account.id} mailbox=#{mailbox_name} reason=#{inspect(reason)}; falling back to header search"
        )

        Cennad.IMAP.Client.close(client)

        case header_search_fallback(account, mailbox_name, header_criteria) do
          {:ok, fallback_client, uid_val2, fallback_uids} ->
            fetch_and_persist_search_uids(
              fallback_client,
              user_id,
              account,
              mailbox_name,
              uid_val2,
              fallback_uids,
              limit,
              personal_cat,
              acc
            )

          {:error, fallback_client} ->
            {fallback_client, acc}
        end
    end
  end

  defp header_search_fallback(account, mailbox_name, header_criteria) do
    with {:ok, client} <- connect_search_client(account) do
      case Cennad.IMAP.Client.examine(client, mailbox_name) do
        {:ok, client, info} ->
          case Cennad.IMAP.Client.uid_search(client, header_criteria) do
            {:ok, client, uids} ->
              {:ok, client, info.uid_validity || 1, uids}

            {:error, reason} ->
              Logger.warning(
                "IMAP header fallback search failed account_id=#{account.id} mailbox=#{mailbox_name} reason=#{inspect(reason)}"
              )

              Cennad.IMAP.Client.close(client)
              {:error, nil}
          end

        {:error, _reason} ->
          Cennad.IMAP.Client.close(client)
          {:error, nil}
      end
    else
      _ -> {:error, nil}
    end
  end

  defp fetch_and_persist_search_uids(
         client,
         user_id,
         account,
         mailbox_name,
         uid_val,
         matched_uids,
         limit,
         personal_cat,
         acc
       ) do
    top_uids = matched_uids |> Enum.sort(:desc) |> Enum.take(limit)

    if top_uids == [] do
      {client, acc}
    else
      {:ok, existing_by_uid} =
        Repo.with_tenant(user_id, fn ->
          from(m in Message,
            where:
              m.account_id == ^account.id and m.mailbox == ^mailbox_name and
                m.uid in ^top_uids and is_nil(m.deleted_at)
          )
          |> Repo.all(user_id: user_id)
          |> Map.new(&{&1.uid, &1})
        end)

      missing_uids = Enum.reject(top_uids, &Map.has_key?(existing_by_uid, &1))

      {next_client, discovered_by_uid} =
        missing_uids
        |> Enum.chunk_every(20)
        |> Enum.reduce({client, %{}}, fn chunk, {cur_client, found_map} ->
          if cur_client do
            case Cennad.IMAP.Client.uid_fetch(
                   cur_client,
                   chunk,
                   ["UID", "FLAGS", "RFC822.SIZE", "INTERNALDATE", "BODY.PEEK[HEADER]"]
                 ) do
              {:ok, updated_client, fetched_list} ->
                next_map =
                  Enum.reduce(fetched_list, found_map, fn fetched, map_acc ->
                    persist_search_discovered_header(
                      map_acc,
                      user_id,
                      account,
                      mailbox_name,
                      uid_val,
                      personal_cat,
                      fetched
                    )
                  end)

                {updated_client, next_map}

              {:error, reason} ->
                Logger.warning(
                  "IMAP search header fetch failed account_id=#{account.id} mailbox=#{mailbox_name} reason=#{inspect(reason)}"
                )

                {nil, found_map}
            end
          else
            {nil, found_map}
          end
        end)

      ordered =
        Enum.flat_map(top_uids, fn uid ->
          case Map.get(existing_by_uid, uid) || Map.get(discovered_by_uid, uid) do
            %Message{} = msg -> [msg]
            nil -> []
          end
        end)

      {next_client, acc ++ ordered}
    end
  end

  defp persist_search_discovered_header(
         acc,
         user_id,
         account,
         mailbox_name,
         uid_val,
         cats,
         fetched
       ) do
    raw_hdr = get_in(fetched, [:bodies, "BODY[HEADER]"]) || ""
    mime = MIME.parse(raw_hdr <> "\r\n\r\n")
    prov = Provenance.analyze(mime)

    true_date =
      MIME.parse_email_datetime(
        Map.get(fetched, :internal_date_raw),
        mime.envelope.date_raw
      )

    junk_box = account.junk_mailbox || "Junk"
    is_junk? = mailbox_name == junk_box

    category_id =
      cond do
        is_junk? -> cats.quarantine && cats.quarantine.id
        mailbox_name == "INBOX" -> cats.personal && cats.personal.id
        true -> nil
      end

    attrs = %{
      account_id: account.id,
      mailbox: mailbox_name,
      uid: fetched.uid,
      uid_validity: uid_val,
      message_id_header: mime.envelope.message_id,
      thread_key: mime.envelope.thread_key,
      flags: Map.get(fetched, :flags, []),
      internal_date: true_date,
      size_bytes: Map.get(fetched, :size_bytes, byte_size(raw_hdr)),
      has_attachments: false,
      encrypted_envelope: stringify_envelope(mime.envelope),
      provenance: stringify_map(prov),
      tracker_count: 0,
      unsubscribe_info: stringify_map(prov.unsubscribe),
      category_id: category_id,
      priority: if(is_junk?, do: "low", else: "normal"),
      spam_score: if(is_junk?, do: 1.0, else: 0.0),
      triage_status: "search_discovered",
      ai_model: "imap_search"
    }

    case Mail.upsert_message_metadata(user_id, attrs) do
      {:ok, saved} ->
        Map.put(acc, saved.uid, saved)

      {:error, _} ->
        {:ok, raced} =
          Repo.with_tenant(user_id, fn ->
            from(m in Message,
              where:
                m.account_id == ^account.id and m.mailbox == ^mailbox_name and
                  m.uid == ^fetched.uid and is_nil(m.deleted_at),
              limit: 1
            )
            |> Repo.one(user_id: user_id)
          end)

        case raced do
          %Message{} = raced -> Map.put(acc, raced.uid, raced)
          nil -> acc
        end
    end
  end

  defp partition_backfill_uids(_client, missing_desc, _now, 0), do: {missing_desc, []}

  defp partition_backfill_uids(client, missing_desc, now, cap_days) when cap_days > 0 do
    cutoff = DateTime.add(now, -cap_days * 86_400, :second)
    since_str = format_imap_search_date(cutoff)

    case Cennad.IMAP.Client.uid_search(client, "SINCE #{since_str}") do
      {:ok, _client, recent_uids} ->
        recent_set = MapSet.new(recent_uids)

        {Enum.filter(missing_desc, &MapSet.member?(recent_set, &1)),
         Enum.reject(missing_desc, &MapSet.member?(recent_set, &1))}

      {:error, _} ->
        {missing_desc, []}
    end
  end

  @imap_months %{
    1 => "Jan",
    2 => "Feb",
    3 => "Mar",
    4 => "Apr",
    5 => "May",
    6 => "Jun",
    7 => "Jul",
    8 => "Aug",
    9 => "Sep",
    10 => "Oct",
    11 => "Nov",
    12 => "Dec"
  }

  defp format_imap_search_date(%DateTime{} = dt) do
    mon = Map.fetch!(@imap_months, dt.month)
    day = String.pad_leading(Integer.to_string(dt.day), 2, "0")
    "#{day}-#{mon}-#{dt.year}"
  end

  defp ingest_headers_only_capped_message(user_id, account, mailbox, uid_val, fetched, cap_days) do
    raw_hdr = get_in(fetched, [:bodies, "BODY[HEADER]"]) || ""
    mime = MIME.parse(raw_hdr <> "\r\n\r\n")
    prov = Provenance.analyze(mime)
    manipulation_signals = Triage.detect_prompt_manipulation_signals(mime, prov)

    prov =
      Map.merge(prov, %{disguised_links: [], prompt_manipulation_signals: manipulation_signals})

    true_date =
      MIME.parse_email_datetime(
        Map.get(fetched, :internal_date_raw),
        mime.envelope.date_raw
      )

    empty_privacy = %{
      detections: [],
      disguised_links: [],
      html_sanitized: nil,
      remote_image_count: 0,
      blocked_beacon_count: 0,
      unwrapped_link_count: 0
    }

    {:ok, verdict} =
      Triage.evaluate_backfill_capped_message(user_id, mime, prov, empty_privacy, cap_days)

    msg_attrs = %{
      account_id: account.id,
      mailbox: mailbox,
      uid: fetched.uid,
      uid_validity: uid_val,
      message_id_header: mime.envelope.message_id,
      thread_key: mime.envelope.thread_key,
      flags: Map.get(fetched, :flags, []),
      internal_date: true_date,
      size_bytes: Map.get(fetched, :size_bytes, byte_size(raw_hdr)),
      has_attachments: false,
      encrypted_envelope: stringify_envelope(mime.envelope),
      provenance: stringify_map(prov),
      tracker_count: 0,
      unsubscribe_info: stringify_map(prov.unsubscribe),
      category_id: verdict.category_id,
      priority: verdict.priority,
      spam_score: verdict.spam_score,
      triage_status: Map.get(verdict, :triage_status, "skipped_age_cap"),
      ai_model: verdict.ai_model,
      ai_reasoning_encrypted: verdict.reasoning
    }

    Mail.upsert_message_metadata(user_id, msg_attrs)
  end
end
