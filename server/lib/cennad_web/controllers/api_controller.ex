defmodule CennadWeb.ApiController do
  @moduledoc """
  Unified JSON sync, hydration, triage feedback, privacy telemetry, image proxy,
  and outbound mail controller. Every authenticated action operates strictly under
  `conn.assigns.user_id`.
  """
  use CennadWeb, :controller
  require Logger

  alias Cennad.{Accounts, FileShares, Ingest, Mail, Privacy, Runtime, SMTP, Triage}
  alias Cennad.Mail.Message
  alias Cennad.Privacy.ImageProxy
  alias Cennad.Workers.ImapExpungeWorker

  # --- Health & Auth ---

  def health(conn, _params) do
    json(conn, %{status: "ok", app: "cennad"})
  end

  def register(conn, %{"email" => email, "password" => password} = params) do
    default_allow =
      if Application.get_env(:cennad, :allow_registration_default, true),
        do: "true",
        else: "false"

    raw_allow =
      System.get_env("CENNAD_ALLOW_REGISTRATION") ||
        System.get_env("ALLOW_PUBLIC_REGISTRATION") ||
        default_allow

    registration_enabled? = String.downcase(String.trim(raw_allow)) in ["true", "1", "yes"]
    invite_required = System.get_env("CENNAD_REGISTRATION_INVITE_CODE")
    supplied_invite = to_string(params["invite_code"] || "")

    invite_invalid? =
      is_binary(invite_required) and invite_required != "" and
        not Plug.Crypto.secure_compare(supplied_invite, invite_required)

    cond do
      not registration_enabled? ->
        conn
        |> put_status(:forbidden)
        |> json(%{error: "New user registration is disabled on this server."})

      invite_invalid? ->
        conn
        |> put_status(:forbidden)
        |> json(%{error: "A valid invite code is required to register on this server."})

      true ->
        case Accounts.register_user(%{email: email, password: password}) do
          {:ok, user} ->
            {:ok, token, _} =
              Accounts.issue_api_token(user,
                device_name: params["device_name"],
                apns_token: params["apns_token"]
              )

            conn
            |> put_status(:created)
            |> json(%{
              user: %{id: user.id, email: user.email, sync_seq: user.next_sync_seq},
              token: token
            })

          {:error, changeset} ->
            conn
            |> put_status(:unprocessable_entity)
            |> json(%{errors: format_changeset_errors(changeset)})
        end
    end
  end

  def login(conn, %{"email" => email, "password" => password} = params) do
    case Accounts.authenticate_user(email, password) do
      {:ok, user} ->
        {:ok, token, _} =
          Accounts.issue_api_token(user,
            device_name: params["device_name"],
            apns_token: params["apns_token"]
          )

        if Application.get_env(:cennad, :start_runtime_on_boot, true) do
          Runtime.ensure_all_user_accounts_started(user.id)
        end

        json(conn, %{
          user: %{id: user.id, email: user.email, sync_seq: user.next_sync_seq},
          token: token
        })

      {:error, :invalid_credentials} ->
        conn
        |> put_status(:unauthorized)
        |> json(%{error: "invalid_credentials"})
    end
  end

  def logout(conn, _params) do
    case bearer_token(conn) do
      token when is_binary(token) -> Accounts.revoke_api_token(token)
      _ -> :ok
    end

    send_resp(conn, 204, "")
  end

  def list_sessions(conn, _params) do
    sessions = Accounts.list_active_sessions(conn.assigns.user_id, bearer_token(conn))
    json(conn, %{sessions: sessions})
  end

  def revoke_session(conn, %{"id" => session_id}) do
    with {:ok, _} <- Ecto.UUID.cast(session_id),
         :ok <- Accounts.revoke_session_by_id(conn.assigns.user_id, session_id) do
      send_resp(conn, 204, "")
    else
      _ -> conn |> put_status(:not_found) |> json(%{error: "not_found"})
    end
  end

  def change_password(
        conn,
        %{"current_password" => current_password, "new_password" => new_password}
      ) do
    user = conn.assigns.current_user

    case Accounts.change_user_password(
           user,
           to_string(current_password),
           to_string(new_password),
           bearer_token(conn)
         ) do
      {:ok, _updated} ->
        json(conn, %{status: "password_updated"})

      {:error, :invalid_current_password} ->
        conn
        |> put_status(:unauthorized)
        |> json(%{error: "Current password is incorrect."})

      {:error, %Ecto.Changeset{} = cs} ->
        conn
        |> put_status(:unprocessable_entity)
        |> json(%{errors: format_changeset_errors(cs)})
    end
  end

  def delete_user_account(conn, %{"password" => password})
      when is_binary(password) and password != "" do
    case Accounts.delete_user_account(conn.assigns.current_user, password) do
      :ok ->
        send_resp(conn, 204, "")

      {:error, :invalid_password} ->
        conn
        |> put_status(:unauthorized)
        |> json(%{error: "Current password is incorrect."})
    end
  end

  def delete_user_account(conn, _params) do
    conn
    |> put_status(:unprocessable_entity)
    |> json(%{error: "Password is required to delete your account."})
  end

  def register_push_token(conn, %{"apns_token" => apns_token} = params)
      when is_binary(apns_token) do
    case bearer_token(conn) do
      token when is_binary(token) ->
        case Accounts.update_apns_token(token, apns_token, params["device_name"]) do
          :ok ->
            json(conn, %{status: "registered"})

          {:error, :invalid_apns_token} ->
            conn |> put_status(:unprocessable_entity) |> json(%{error: "invalid_apns_token"})

          {:error, _} ->
            conn |> put_status(:not_found) |> json(%{error: "session_not_found"})
        end

      _ ->
        conn |> put_status(:unauthorized) |> json(%{error: "unauthorized"})
    end
  end

  # --- Bootstrap & Delta Sync ---

  def bootstrap(conn, _params) do
    user = conn.assigns.current_user
    user_id = user.id

    if Application.get_env(:cennad, :start_runtime_on_boot, true) do
      Runtime.ensure_all_user_accounts_started(user_id)
      Runtime.check_all_user_accounts_now(user_id)
    end

    categories = Mail.list_categories(user_id) |> Enum.map(&serialize_category/1)
    accounts = Mail.list_mail_accounts(user_id) |> Enum.map(&serialize_account/1)
    playbook = Mail.latest_playbook(user_id)
    preferences = Accounts.get_preferences(user_id)
    drafts = Mail.list_compose_drafts(user_id) |> Enum.map(&serialize_draft/1)
    contacts = Mail.list_trusted_contact_addresses(user_id)
    blocking_rules = Privacy.list_blocking_rules(user_id) |> Enum.map(&serialize_rule/1)

    json(conn, %{
      user: %{id: user.id, email: user.email, sync_seq: user.next_sync_seq},
      categories: categories,
      accounts: accounts,
      playbook: serialize_playbook(playbook),
      preferences: preferences,
      drafts: drafts,
      contacts: contacts,
      blocking_rules: blocking_rules,
      contact_hmac_key: Base.encode64(Cennad.Vault.device_contact_hmac_key(user_id)),
      file_sharing: FileShares.public_config()
    })
  end

  def sync(conn, params) do
    user = conn.assigns.current_user
    user_id = user.id
    since_seq = parse_non_neg_int(params["since_seq"], 0)
    limit = parse_non_neg_int(params["limit"], 250) |> min(500)
    initial_limit = parse_pos_int(params["initial_limit"])
    window_days = parse_pos_int(params["window_days"])

    categories_map = Mail.list_categories(user_id) |> Map.new(&{&1.id, &1})
    fresh_user = Accounts.get_user(user_id)

    if since_seq == 0 and (initial_limit != nil or window_days != nil) do
      eff_limit = min(initial_limit || 500, 2_000)

      {window_msgs, has_older} =
        Mail.list_initial_window(user_id, limit: eff_limit, window_days: window_days)

      json(conn, %{
        sync_seq: fresh_user.next_sync_seq,
        has_more: false,
        has_older_on_server: has_older,
        messages: Enum.map(window_msgs, &Ingest.serialize_message_metadata(&1, categories_map)),
        categories: Mail.list_categories(user_id) |> Enum.map(&serialize_category/1),
        accounts: Mail.list_mail_accounts(user_id) |> Enum.map(&serialize_account/1),
        preferences: Accounts.get_preferences(user_id)
      })
    else
      changes = Mail.list_changes_since(user_id, since_seq, limit: limit)

      has_more = length(changes) == limit and changes != []

      next_cursor =
        cond do
          has_more -> List.last(changes).sync_seq
          changes != [] -> max(List.last(changes).sync_seq, fresh_user.next_sync_seq)
          true -> max(since_seq, fresh_user.next_sync_seq)
        end

      json(conn, %{
        sync_seq: next_cursor,
        has_more: has_more,
        messages: Enum.map(changes, &Ingest.serialize_message_metadata(&1, categories_map)),
        categories: Mail.list_categories(user_id) |> Enum.map(&serialize_category/1),
        accounts: Mail.list_mail_accounts(user_id) |> Enum.map(&serialize_account/1),
        preferences: Accounts.get_preferences(user_id)
      })
    end
  end

  def older_messages(conn, params) do
    user_id = conn.assigns.user_id
    limit = parse_non_neg_int(params["limit"], 100) |> max(1) |> min(250)

    before_dt =
      case params["before_date"] do
        raw when is_binary(raw) ->
          case DateTime.from_iso8601(raw) do
            {:ok, dt, _} -> dt
            _ -> nil
          end

        _ ->
          nil
      end

    if is_nil(before_dt) do
      conn |> put_status(:bad_request) |> json(%{error: "invalid_before_date"})
    else
      categories_map = Mail.list_categories(user_id) |> Map.new(&{&1.id, &1})

      cat_id =
        case params["category_slug"] do
          slug when is_binary(slug) and slug != "" ->
            case Mail.get_category_by_slug(user_id, slug) do
              %{id: id} -> id
              _ -> nil
            end

          _ ->
            nil
        end

      mailbox =
        case params["mailbox"] do
          m when m in ["INBOX", "Sent", "Archive", "Trash", "Junk"] -> m
          _ -> nil
        end

      {msgs, has_more} =
        Mail.list_older_messages(user_id, before_dt,
          limit: limit,
          mailbox: mailbox,
          category_id: cat_id
        )

      json(conn, %{
        messages: Enum.map(msgs, &Ingest.serialize_message_metadata(&1, categories_map)),
        has_more: has_more
      })
    end
  end

  def search_messages(conn, params) do
    user_id = conn.assigns.user_id
    query = String.trim(to_string(params["query"] || ""))
    limit = parse_non_neg_int(params["limit"], 40) |> max(1) |> min(50)

    mailbox =
      case params["mailbox"] do
        m when m in ["all", "inbox", "sent", "archive", "trash", "junk"] -> m
        _ -> "all"
      end

    categories_map = Mail.list_categories(user_id) |> Map.new(&{&1.id, &1})
    {:ok, msgs} = Ingest.search_messages_remote(user_id, query, limit: limit, mailbox: mailbox)

    json(conn, %{
      messages: Enum.map(msgs, &Ingest.serialize_message_metadata(&1, categories_map))
    })
  end

  # --- Accounts & Categories ---

  def list_accounts(conn, _params) do
    accounts = Mail.list_mail_accounts(conn.assigns.user_id) |> Enum.map(&serialize_account/1)
    json(conn, %{accounts: accounts})
  end

  def create_account(conn, params) do
    user_id = conn.assigns.user_id
    imap_host = String.trim(to_string(params["imap_host"] || ""))
    imap_port = parse_non_neg_int(params["imap_port"], 993)
    smtp_host = String.trim(to_string(params["smtp_host"] || ""))
    smtp_port = parse_non_neg_int(params["smtp_port"], 465)
    email_address = String.trim(to_string(params["email_address"] || ""))
    username = String.trim(to_string(params["username"] || email_address))
    password = to_string(params["password"] || "")

    verify_result =
      with :ok <-
             map_mail_endpoint_error(
               ImageProxy.validate_mail_endpoint(imap_host, imap_port, [993, 143]),
               "IMAP",
               imap_port
             ),
           :ok <-
             map_mail_endpoint_error(
               ImageProxy.validate_mail_endpoint(smtp_host, smtp_port, [465, 587]),
               "SMTP",
               smtp_port
             ) do
        if params["skip_verify"] == true and
             Application.get_env(:cennad, :allow_local_mail_endpoints, false) do
          {:ok, %{}}
        else
          Cennad.IMAP.Client.verify_credentials(
            host: imap_host,
            port: imap_port,
            username: username,
            password: password
          )
        end
      end

    case verify_result do
      {:error, human_error} ->
        conn
        |> put_status(:unprocessable_entity)
        |> json(%{error: human_error})

      {:ok, _inbox_info} ->
        attrs = %{
          label: params["label"],
          email_address: email_address,
          imap_host: imap_host,
          imap_port: imap_port,
          smtp_host: smtp_host,
          smtp_port: smtp_port,
          junk_mailbox: params["junk_mailbox"] || "Junk",
          sent_mailbox: params["sent_mailbox"] || "Sent",
          ai_config: %{},
          identities: params["identities"] || [],
          triage_context: params["triage_context"],
          status: "active",
          last_error: nil,
          encrypted_credentials: %{
            "username" => username,
            "password" => password
          }
        }

        case Mail.create_mail_account(user_id, attrs) do
          {:ok, account} ->
            if Application.get_env(:cennad, :start_runtime_on_boot, true) do
              _ =
                Runtime.ensure_account_started(user_id, account,
                  on_new_uids: &Ingest.process_new_uids/1
                )
            end

            broadcast_accounts_updated(user_id)

            conn
            |> put_status(:created)
            |> json(%{account: serialize_account(account)})

          {:error, cs} ->
            conn
            |> put_status(:unprocessable_entity)
            |> json(%{errors: format_changeset_errors(cs)})
        end
    end
  end

  def update_account(conn, %{"id" => account_id} = params) do
    user_id = conn.assigns.user_id

    with {:ok, _} <- Ecto.UUID.cast(account_id),
         %Mail.MailAccount{} = existing <- Mail.get_mail_account(user_id, account_id) do
      imap_host = String.trim(to_string(params["imap_host"] || existing.imap_host))
      imap_port = parse_non_neg_int(params["imap_port"], existing.imap_port)
      smtp_host = String.trim(to_string(params["smtp_host"] || existing.smtp_host))
      smtp_port = parse_non_neg_int(params["smtp_port"], existing.smtp_port)
      email_address = String.trim(to_string(params["email_address"] || existing.email_address))

      username =
        String.trim(
          to_string(
            params["username"] || existing.encrypted_credentials["username"] || email_address
          )
        )

      password =
        case params["password"] do
          p when is_binary(p) and p != "" -> p
          _ -> existing.encrypted_credentials["password"]
        end

      password_changed? = is_binary(params["password"]) and params["password"] != ""

      connection_changed? =
        imap_host != existing.imap_host or imap_port != existing.imap_port or
          smtp_host != existing.smtp_host or smtp_port != existing.smtp_port or
          username != (existing.encrypted_credentials["username"] || "") or
          password_changed? or existing.status == "error"

      verify_update =
        if connection_changed? do
          with :ok <-
                 map_mail_endpoint_error(
                   ImageProxy.validate_mail_endpoint(imap_host, imap_port, [993, 143]),
                   "IMAP",
                   imap_port
                 ),
               :ok <-
                 map_mail_endpoint_error(
                   ImageProxy.validate_mail_endpoint(smtp_host, smtp_port, [465, 587]),
                   "SMTP",
                   smtp_port
                 ) do
            if params["skip_verify"] == true and
                 Application.get_env(:cennad, :allow_local_mail_endpoints, false) do
              {:ok, %{}}
            else
              Cennad.IMAP.Client.verify_credentials(
                host: imap_host,
                port: imap_port,
                username: username,
                password: password
              )
            end
          end
        else
          {:ok, %{}}
        end

      case verify_update do
        {:error, human_error} ->
          conn
          |> put_status(:unprocessable_entity)
          |> json(%{error: human_error})

        {:ok, _info} ->
          if connection_changed? do
            Runtime.stop_account(user_id, account_id)
          end

          identities =
            if Map.has_key?(params, "identities") do
              params["identities"] || []
            else
              existing.identities || []
            end

          triage_context =
            if Map.has_key?(params, "triage_context") do
              params["triage_context"]
            else
              existing.triage_context
            end

          attrs = %{
            label: params["label"] || existing.label,
            email_address: email_address,
            imap_host: imap_host,
            imap_port: imap_port,
            smtp_host: smtp_host,
            smtp_port: smtp_port,
            identities: identities,
            triage_context: triage_context,
            status: "active",
            last_error: nil,
            encrypted_credentials: %{
              "username" => username,
              "password" => password
            }
          }

          case Mail.update_mail_account(user_id, account_id, attrs) do
            {:ok, updated} ->
              if connection_changed? and
                   Application.get_env(:cennad, :start_runtime_on_boot, true) do
                _ =
                  Runtime.ensure_account_started(user_id, updated,
                    on_new_uids: &Ingest.process_new_uids/1
                  )
              end

              broadcast_accounts_updated(user_id)
              json(conn, %{account: serialize_account(updated)})

            {:error, cs} ->
              conn
              |> put_status(:unprocessable_entity)
              |> json(%{errors: format_changeset_errors(cs)})
          end
      end
    else
      _ ->
        conn |> put_status(:not_found) |> json(%{error: "not_found"})
    end
  end

  def delete_account(conn, %{"id" => account_id}) do
    user_id = conn.assigns.user_id

    with {:ok, _} <- Ecto.UUID.cast(account_id),
         :ok <- Runtime.stop_account(user_id, account_id),
         :ok <- Mail.delete_mail_account(user_id, account_id) do
      broadcast_accounts_updated(user_id, account_id)
      send_resp(conn, 204, "")
    else
      _ ->
        conn |> put_status(:not_found) |> json(%{error: "not_found"})
    end
  end

  def backfill_account(conn, %{"id" => account_id}) do
    user_id = conn.assigns.user_id

    with {:ok, _} <- Ecto.UUID.cast(account_id),
         {:ok, %{queued: queued, account: account}} <-
           Ingest.start_full_backfill(user_id, account_id) do
      conn
      |> put_status(:accepted)
      |> json(%{queued: queued, account: serialize_account(account)})
    else
      _ ->
        conn |> put_status(:not_found) |> json(%{error: "not_found"})
    end
  end

  def dismiss_account_backfill(conn, %{"id" => account_id}) do
    user_id = conn.assigns.user_id

    with {:ok, _} <- Ecto.UUID.cast(account_id),
         {:ok, account} <- Mail.set_account_backfill_state(user_id, account_id, "dismissed", 0) do
      broadcast_accounts_updated(user_id)
      json(conn, %{account: serialize_account(account)})
    else
      _ ->
        conn |> put_status(:not_found) |> json(%{error: "not_found"})
    end
  end

  def list_categories(conn, _params) do
    categories = Mail.list_categories(conn.assigns.user_id) |> Enum.map(&serialize_category/1)
    json(conn, %{categories: categories})
  end

  def create_category(conn, params) do
    user_id = conn.assigns.user_id

    attrs = %{
      name: params["name"],
      slug: params["slug"],
      icon: params["icon"] || "folder",
      color: params["color"] || "indigo",
      ai_description: params["ai_description"],
      notify_policy: params["notify_policy"] || "silent_badge",
      move_to_junk: params["move_to_junk"] == true,
      sort_order: params["sort_order"] || 100
    }

    case Mail.create_category(user_id, attrs) do
      {:ok, cat} ->
        broadcast_categories_updated(user_id)
        conn |> put_status(:created) |> json(%{category: serialize_category(cat)})

      {:error, cs} ->
        conn |> put_status(:unprocessable_entity) |> json(%{errors: format_changeset_errors(cs)})
    end
  end

  def update_category(conn, %{"id" => cat_id} = params) do
    user_id = conn.assigns.user_id

    attrs =
      %{}
      |> maybe_put_param(:name, params["name"])
      |> maybe_put_param(:icon, params["icon"])
      |> maybe_put_param(:color, params["color"])
      |> maybe_put_param(:ai_description, params["ai_description"])
      |> maybe_put_param(:notify_policy, params["notify_policy"])

    with {:ok, _} <- Ecto.UUID.cast(cat_id),
         {:ok, cat} <- Mail.update_category(user_id, cat_id, attrs) do
      broadcast_categories_updated(user_id)
      json(conn, %{category: serialize_category(cat)})
    else
      {:error, %Ecto.Changeset{} = cs} ->
        conn |> put_status(:unprocessable_entity) |> json(%{errors: format_changeset_errors(cs)})

      _ ->
        conn |> put_status(:not_found) |> json(%{error: "not_found"})
    end
  end

  def delete_category(conn, %{"id" => cat_id}) do
    user_id = conn.assigns.user_id

    with {:ok, _} <- Ecto.UUID.cast(cat_id),
         :ok <- Mail.delete_category(user_id, cat_id) do
      broadcast_categories_updated(user_id)
      broadcast_sync_required(user_id, "category_deleted")
      send_resp(conn, 204, "")
    else
      {:error, :system_category} ->
        conn
        |> put_status(:unprocessable_entity)
        |> json(%{
          error:
            "Built-in categories cannot be deleted, though their AI description and notifications can be edited."
        })

      _ ->
        conn |> put_status(:not_found) |> json(%{error: "not_found"})
    end
  end

  # --- Hydration, Attachment Streaming, Flags, Feedback, Unsubscribe & Send ---

  def hydrate_messages(conn, %{"message_ids" => ids}) when is_list(ids) do
    {:ok, hydrated} = Ingest.hydrate_for_client(conn.assigns.user_id, Enum.take(ids, 50))
    json(conn, %{hydrated: hydrated})
  end

  def apply_device_triage(conn, %{"verdicts" => verdicts}) when is_list(verdicts) do
    user_id = conn.assigns.user_id
    categories_list = Mail.list_categories(user_id)
    categories_by_slug = Map.new(categories_list, &{&1.slug, &1})
    categories_by_id = Map.new(categories_list, &{&1.id, &1})
    fallback_cat = Map.get(categories_by_slug, "personal") || List.first(categories_list)
    accounts_by_id = Mail.list_mail_accounts(user_id) |> Map.new(&{&1.id, &1})

    updated_msgs =
      verdicts
      |> Enum.take(50)
      |> Enum.flat_map(fn item ->
        with true <- is_map(item),
             msg_id when is_binary(msg_id) <- item["message_id"],
             {:ok, _} <- Ecto.UUID.cast(msg_id),
             %Message{} = msg when msg.triage_status != "manual" <-
               Mail.get_message(user_id, msg_id) do
          slug =
            item["category_slug"]
            |> to_string()
            |> String.trim()
            |> String.downcase()

          raw_prio =
            case to_string(item["priority"] || "normal") |> String.trim() |> String.downcase() do
              p when p in ["urgent", "normal", "low"] -> p
              _ -> "normal"
            end

          spam_score =
            case item["spam_score"] do
              s when is_float(s) -> s |> max(0.0) |> min(1.0)
              s when is_integer(s) -> (s * 1.0) |> max(0.0) |> min(1.0)
              _ -> if(slug == "quarantine", do: 0.9, else: 0.05)
            end

          reasoning =
            (item["reasoning"] || "Sorted on-device with Apple Intelligence")
            |> to_string()
            |> String.trim()
            |> String.slice(0, 500)

          model_used =
            case item["model_used"] do
              m when is_binary(m) and m != "" -> String.slice(String.trim(m), 0, 64)
              _ -> "apple_foundation_models"
            end

          env_map = msg.encrypted_envelope || %{}
          prov_map = msg.provenance || %{}

          clamp_env = %{
            from_address: env_map["from_address"] || "",
            from_domain: env_map["from_domain"] || "",
            subject: env_map["subject"] || "",
            in_reply_to: env_map["in_reply_to"]
          }

          reconciled =
            Cennad.Privacy.TrackerInspector.reconcile_stored_provenance(
              prov_map,
              clamp_env.from_domain
            )

          effective_prov_map = reconciled.provenance

          clamp_prov = %{
            trust_level: effective_prov_map["trust_level"] || "neutral",
            cold_outreach_signals: effective_prov_map["cold_outreach_signals"] || [],
            sending_esp: effective_prov_map["sending_esp"],
            is_bulk_or_automated: effective_prov_map["is_bulk_or_automated"] == true,
            return_path_aligned: Map.get(effective_prov_map, "return_path_aligned", true),
            auth: effective_prov_map["auth"] || %{},
            warnings: effective_prov_map["warnings"] || [],
            disguised_links: reconciled.disguised_links,
            unsubscribe: msg.unsubscribe_info || %{},
            prompt_manipulation_signals:
              List.wrap(effective_prov_map["prompt_manipulation_signals"] || [])
          }

          excluded_slugs =
            case item["excluded_category_slugs"] do
              list when is_list(list) -> Enum.filter(list, &is_binary/1)
              _ -> []
            end

          has_body? = item["has_body"] != false

          clamped =
            Cennad.Triage.apply_post_llm_clamps(
              user_id,
              categories_list,
              clamp_env,
              clamp_prov,
              %{disguised_links: reconciled.disguised_links},
              %{
                category_slug: slug,
                priority: raw_prio,
                spam_score: spam_score,
                model_used: model_used,
                reasoning: reasoning
              },
              internal_date: msg.internal_date,
              manipulation_signals: clamp_prov.prompt_manipulation_signals,
              excluded_slugs: excluded_slugs,
              has_body: has_body?
            )

          target_cat = Map.get(categories_by_id, clamped.category_id) || fallback_cat

          update_attrs = %{
            category_id: target_cat && target_cat.id,
            priority: clamped.priority,
            spam_score: clamped.spam_score,
            triage_status: "triaged",
            ai_model: clamped.ai_model,
            ai_reasoning_encrypted: clamped.reasoning
          }

          update_attrs =
            if reconciled.changed?,
              do: Map.put(update_attrs, :provenance, effective_prov_map),
              else: update_attrs

          {:ok, updated} = Mail.update_message_by_id(user_id, msg.id, update_attrs)

          acct = Map.get(accounts_by_id, msg.account_id)
          junk_box = (acct && acct.junk_mailbox) || "Junk"

          recent_for_auto_junk? =
            is_struct(msg.internal_date, DateTime) and
              DateTime.diff(DateTime.utc_now(), msg.internal_date, :second) <= 48 * 3_600

          allow_move_to_junk? = excluded_slugs != [] or recent_for_auto_junk?

          final_msg =
            sync_junk_mailbox_transition(
              user_id,
              acct,
              updated,
              target_cat,
              junk_box,
              allow_move_to_junk?: allow_move_to_junk?
            )

          serialized = Ingest.serialize_message_metadata(final_msg, categories_by_id)
          broadcast_mail_synced(user_id, [serialized])

          [serialized]
        else
          _ -> []
        end
      end)

    json(conn, %{messages: updated_msgs})
  end

  def apply_device_triage(conn, _params) do
    conn |> put_status(:bad_request) |> json(%{error: "verdicts_required"})
  end

  def requeue_device_triage(conn, %{"scope" => "rescue_device_quarantine"}) do
    user_id = conn.assigns.user_id
    candidates = Mail.list_device_quarantine_rescue_candidates(user_id)
    categories = Mail.list_categories(user_id)
    accounts_by_id = Mail.list_mail_accounts(user_id) |> Map.new(&{&1.id, &1})

    non_quarantine_fallback =
      Enum.find(categories, &(&1.slug == "newsletters")) ||
        Enum.find(categories, &(&1.slug == "transactional")) ||
        Enum.find(categories, &(&1.slug == "personal")) ||
        List.first(categories)

    {queued_count, imap_moves} =
      Enum.reduce(candidates, {0, []}, fn msg, {q_acc, moves_acc} ->
        prov = msg.provenance || %{}
        cold_signals = List.wrap(prov["cold_outreach_signals"] || [])
        manip_signals = List.wrap(prov["prompt_manipulation_signals"] || [])

        if "sales_sequencer_esp" in cold_signals or manip_signals != [] do
          {q_acc, moves_acc}
        else
          heuristic_cat =
            Cennad.Triage.reclassify_with_local_heuristics(user_id, msg, allow_quarantine: false)

          cat =
            if heuristic_cat && heuristic_cat.slug != "quarantine" do
              heuristic_cat
            else
              non_quarantine_fallback
            end

          src_mailbox = msg.mailbox

          {after_move_msg, next_moves} =
            if src_mailbox != "INBOX" do
              moved_msg =
                case Mail.move_message_mailbox(user_id, msg, "INBOX") do
                  {:ok, moved} -> moved
                  _ -> msg
                end

              {moved_msg, [{msg.account_id, src_mailbox, msg} | moves_acc]}
            else
              {msg, moves_acc}
            end

          case Mail.update_message_by_id(user_id, after_move_msg.id, %{
                 category_id: cat && cat.id,
                 priority: "normal",
                 spam_score: 0.0,
                 triage_status: "awaiting_device_ai",
                 ai_model: "pending_on_device",
                 ai_reasoning_encrypted:
                   "Rescued from on-device quarantine for re-sorting (local rules applied)"
               }) do
            {:ok, _} -> {q_acc + 1, next_moves}
            _ -> {q_acc, next_moves}
          end
        end
      end)

    moved_count = length(imap_moves)

    if moved_count > 0 do
      run_imap_mutation(user_id, fn ->
        imap_moves
        |> Enum.group_by(fn {acct_id, src_box, _msg} -> {acct_id, src_box} end, fn {_, _, msg} ->
          msg
        end)
        |> Enum.each(fn {{acct_id, src_box}, group_msgs} ->
          acct = Map.get(accounts_by_id, acct_id)

          if acct do
            group_msgs
            |> Enum.filter(&(&1.uid > 0 or is_binary(&1.message_id_header)))
            |> Enum.chunk_every(50)
            |> Enum.each(fn chunk ->
              Ingest.sync_imap_move_and_update_uids(user_id, acct, src_box, "INBOX", chunk)
            end)
          end
        end)
      end)
    end

    if queued_count > 0 do
      broadcast_sync_required(user_id, "device_quarantine_rescued")
    end

    json(conn, %{queued: queued_count, rescued_from_junk: moved_count})
  end

  def requeue_device_triage(conn, params) do
    user_id = conn.assigns.user_id
    all_non_manual? = params["scope"] == "all_non_manual"
    seven_days_ago = DateTime.add(DateTime.utc_now(), -7 * 86_400, :second)

    messages = Mail.list_requeue_candidates(user_id, all_non_manual?)

    queued_count =
      Enum.reduce(messages, 0, fn msg, acc ->
        cat = Cennad.Triage.reclassify_with_local_heuristics(user_id, msg)

        old_message? =
          is_struct(msg.internal_date, DateTime) and
            DateTime.compare(msg.internal_date, seven_days_ago) == :lt

        effective_prio =
          if old_message? or msg.ai_model == "apple_foundation_models",
            do: "normal",
            else: msg.priority || "normal"

        case Mail.update_message_by_id(user_id, msg.id, %{
               category_id: cat && cat.id,
               priority: effective_prio,
               triage_status: "awaiting_device_ai",
               ai_model: "pending_on_device",
               ai_reasoning_encrypted:
                 "Queued for on-device Apple Intelligence re-sorting (local rules applied)"
             }) do
          {:ok, _} -> acc + 1
          _ -> acc
        end
      end)

    if queued_count > 0 do
      broadcast_sync_required(user_id, "device_triage_requeued")
    end

    json(conn, %{queued: queued_count})
  end

  def download_attachment(conn, %{"id" => msg_id, "part_id" => part_id}) do
    user_id = conn.assigns.user_id

    if not Cennad.IMAP.Wire.valid_part_spec?(part_id) do
      conn |> put_status(:bad_request) |> json(%{error: "invalid_part_id"})
    else
      with {:ok, _} <- Ecto.UUID.cast(msg_id),
           %Message{} = msg <- Mail.get_message(user_id, msg_id),
           {:ok, raw_part} when is_binary(raw_part) <-
             fetch_part_with_self_heal(user_id, msg, part_id) do
        if byte_size(raw_part) > 26_214_400 do
          conn |> put_status(:request_entity_too_large) |> json(%{error: "attachment_too_large"})
        else
          conn
          |> put_resp_header("x-content-type-options", "nosniff")
          |> put_resp_header("content-disposition", "attachment")
          |> put_resp_content_type("application/octet-stream")
          |> send_resp(200, raw_part)
        end
      else
        _ ->
          conn |> put_status(:not_found) |> json(%{error: "not_found"})
      end
    end
  end

  def download_raw(conn, %{"id" => msg_id}) do
    Process.flag(:sensitive, true)
    user_id = conn.assigns.user_id

    with {:ok, _} <- Ecto.UUID.cast(msg_id),
         %Message{} = msg <- Mail.get_message(user_id, msg_id),
         {:ok, raw_bytes} when is_binary(raw_bytes) <- fetch_raw_with_self_heal(user_id, msg) do
      if byte_size(raw_bytes) > 36_700_160 do
        conn |> put_status(:request_entity_too_large) |> json(%{error: "message_too_large"})
      else
        conn
        |> put_resp_header("x-content-type-options", "nosniff")
        |> put_resp_header("content-disposition", "attachment")
        |> put_resp_content_type("message/rfc822")
        |> send_resp(200, raw_bytes)
      end
    else
      _ ->
        conn |> put_status(:not_found) |> json(%{error: "not_found"})
    end
  end

  def update_flags(conn, %{"id" => msg_id, "mode" => mode_str, "flags" => flags})
      when is_list(flags) do
    user_id = conn.assigns.user_id
    mode = parse_flag_mode(mode_str)

    if not Enum.all?(flags, &Cennad.IMAP.Wire.valid_flag_atom?/1) do
      conn |> put_status(:unprocessable_entity) |> json(%{error: "invalid_imap_flag"})
    else
      with {:ok, _} <- Ecto.UUID.cast(msg_id),
           %Message{} = msg <- Mail.get_message(user_id, msg_id) do
        if msg.uid > 0 do
          _ = Runtime.store_flags(user_id, msg.account_id, msg.mailbox, [msg.uid], mode, flags)
        end

        new_flags =
          case mode do
            :add -> Enum.uniq(msg.flags ++ flags)
            :remove -> msg.flags -- flags
            :set -> flags
          end

        {:ok, updated} = Mail.update_message_by_id(user_id, msg.id, %{flags: new_flags})

        categories_map = Mail.list_categories(user_id) |> Map.new(&{&1.id, &1})
        serialized = Ingest.serialize_message_metadata(updated, categories_map)
        broadcast_mail_synced(user_id, [serialized])
        json(conn, %{message: serialized})
      else
        _ ->
          conn |> put_status(:not_found) |> json(%{error: "not_found"})
      end
    end
  end

  def submit_feedback(conn, %{"id" => msg_id, "verdict" => verdict} = params)
      when verdict in ["junk", "keep"] do
    user_id = conn.assigns.user_id

    target_slug =
      params["category_slug"] || if(verdict == "junk", do: "quarantine", else: "personal")

    with {:ok, _} <- Ecto.UUID.cast(msg_id),
         %Message{} = msg <- Mail.get_message(user_id, msg_id),
         %Mail.MailAccount{} = account <- Mail.get_mail_account(user_id, msg.account_id),
         junk_box = account.junk_mailbox || "Junk",
         target_mailbox = feedback_target_mailbox(verdict, msg.mailbox, junk_box),
         prev_playbook = Mail.latest_playbook(user_id),
         {:ok, updated} <-
           Triage.record_feedback(user_id, msg, verdict, target_slug,
             ai_config: %{},
             mailbox: target_mailbox,
             user_note: params["user_note"],
             body_excerpt: params["body_excerpt"],
             priority: params["priority"],
             record_in_guide: params["record_in_guide"] == true
           ) do
      # Sync upstream mailbox move on Junk or Rescue without blocking HTTP response
      if target_mailbox != msg.mailbox and (msg.uid > 0 or is_binary(msg.message_id_header)) do
        run_imap_mutation(user_id, fn ->
          Ingest.sync_imap_move_and_update_uids(user_id, account, msg.mailbox, target_mailbox, [
            msg
          ])
        end)
      end

      categories_map = Mail.list_categories(user_id) |> Map.new(&{&1.id, &1})
      playbook = Mail.latest_playbook(user_id)
      serialized = Ingest.serialize_message_metadata(updated, categories_map)
      broadcast_mail_synced(user_id, [serialized])

      if playbook && (is_nil(prev_playbook) or playbook.version != prev_playbook.version) do
        broadcast_playbook_updated(user_id, playbook)
      end

      json(conn, %{
        message: serialized,
        playbook: serialize_playbook(playbook)
      })
    else
      _ ->
        conn |> put_status(:not_found) |> json(%{error: "not_found"})
    end
  end

  def reclassify_wrong_category(conn, %{"id" => msg_id} = params) do
    user_id = conn.assigns.user_id

    excluded =
      case params["excluded_category_slugs"] do
        list when is_list(list) -> Enum.filter(list, &is_binary/1)
        _ -> []
      end

    body_excerpt =
      if is_binary(params["body_excerpt"]),
        do: String.slice(params["body_excerpt"], 0, 3_000),
        else: nil

    with {:ok, _} <- Ecto.UUID.cast(msg_id),
         %Message{} = msg <- Mail.get_message(user_id, msg_id),
         %Mail.MailAccount{} = account <- Mail.get_mail_account(user_id, msg.account_id) do
      case Triage.reclassify_wrong_category(user_id, msg,
             excluded_category_slugs: excluded,
             body_excerpt: body_excerpt,
             account_context: Mail.MailAccount.formatted_triage_context(account),
             ai_config: account.ai_config || %{}
           ) do
        {:ok, verdict} ->
          categories_map = Mail.list_categories(user_id) |> Map.new(&{&1.id, &1})
          target_cat = Map.get(categories_map, verdict.category_id)
          junk_box = account.junk_mailbox || "Junk"

          {:ok, updated} =
            Mail.update_message_by_id(user_id, msg.id, %{
              category_id: target_cat && target_cat.id,
              priority: verdict.priority,
              spam_score: verdict.spam_score,
              triage_status: "triaged",
              ai_model: verdict.ai_model,
              ai_reasoning_encrypted: verdict.reasoning
            })

          final_msg =
            sync_junk_mailbox_transition(user_id, account, updated, target_cat, junk_box)

          serialized = Ingest.serialize_message_metadata(final_msg, categories_map)
          broadcast_mail_synced(user_id, [serialized])

          json(conn, %{message: serialized})

        {:error, :missing_ai_api_key} ->
          conn
          |> put_status(:unprocessable_entity)
          |> json(%{error: "Configure an AI API key before reclassifying."})

        {:error, _reason} ->
          conn
          |> put_status(:bad_gateway)
          |> json(%{error: "AI reclassification failed; try again shortly."})
      end
    else
      _ ->
        conn |> put_status(:not_found) |> json(%{error: "not_found"})
    end
  end

  def translate_message(conn, %{"id" => msg_id} = params) do
    user_id = conn.assigns.user_id

    target_language =
      case params["target_language"] do
        t when is_binary(t) ->
          trimmed = String.trim(t)
          if trimmed == "", do: "English", else: String.slice(trimmed, 0, 80)

        _ ->
          "English"
      end

    with {:ok, _} <- Ecto.UUID.cast(msg_id),
         %Message{} = msg <- Mail.get_message(user_id, msg_id) do
      env = msg.encrypted_envelope || %{}

      subject =
        case params["subject"] do
          s when is_binary(s) ->
            trimmed = String.trim(s)
            if trimmed != "", do: String.slice(trimmed, 0, 500), else: env["subject"] || ""

          _ ->
            env["subject"] || ""
        end

      body_text = resolve_translatable_body(user_id, msg, params["body_text"])

      if body_text == "" do
        conn
        |> put_status(:unprocessable_entity)
        |> json(%{error: "Message has no translatable text."})
      else
        case resolve_translation_provider(user_id) do
          {:error, error_msg} ->
            conn
            |> put_status(:unprocessable_entity)
            |> json(%{error: error_msg})

          {:ok, mod, ai_cfg} ->
            case mod.translate_email(
                   %{
                     subject: subject,
                     body_text: body_text,
                     target_language: target_language
                   },
                   ai_cfg
                 ) do
              {:ok, res} ->
                json(conn, %{
                  translation: %{
                    translated_subject: res.translated_subject,
                    translated_body: res.translated_body,
                    detected_language: res.detected_language,
                    target_language: target_language,
                    model_used: res.model_used
                  }
                })

              {:error, :missing_ai_api_key} ->
                conn
                |> put_status(:unprocessable_entity)
                |> json(%{error: "Configure an AI API key before translating."})

              {:error, _reason} ->
                conn
                |> put_status(:bad_gateway)
                |> json(%{error: "Translation failed; try again shortly."})
            end
        end
      end
    else
      _ ->
        conn |> put_status(:not_found) |> json(%{error: "not_found"})
    end
  end

  defp resolve_translatable_body(user_id, msg, supplied_body) do
    supplied =
      if is_binary(supplied_body) do
        String.trim(supplied_body)
      else
        ""
      end

    raw =
      if supplied != "" do
        supplied
      else
        case Ingest.hydrate_for_client(user_id, [msg.id]) do
          {:ok, [hydrated | _]} ->
            text =
              to_string(hydrated[:text_plain] || hydrated["text_plain"] || "") |> String.trim()

            if text != "" do
              text
            else
              html = to_string(hydrated[:html_sanitized] || hydrated["html_sanitized"] || "")

              trimmed_html =
                case Regex.run(
                       ~r/<div\b[^>]*(?:class="[^"]*(?:zendesk_quote|zendesk_quoted_reply|gmail_quote|gmail_extra|yahoo_quoted|protonmail_quote)[^"]*"|id="(?:divRplyFwdMsg|appendonsend|mail-editor-reference-message-container)"|data-zendesk-quote)[^>]*>|<blockquote\b[^>]*(?:type="cite"|class="[^"]*(?:zendesk_quote|gmail_quote|yahoo_quoted|protonmail_quote)[^"]*")[^>]*>/i,
                       html,
                       return: :index
                     ) do
                  [{idx, _len} | _] when idx > 0 ->
                    prefix = binary_part(html, 0, idx)
                    if String.trim(prefix) != "", do: prefix, else: html

                  _ ->
                    html
                end

              trimmed_html
              |> String.replace(~r/<style\b[^>]*>[\s\S]*?<\/style>/i, "")
              |> String.replace(~r/<script\b[^>]*>[\s\S]*?<\/script>/i, "")
              |> String.replace(~r/<br\s*\/?>/i, "\n")
              |> String.replace(~r/<\/(p|div|tr|li|h[1-6])>/i, "\n")
              |> String.replace(~r/<[^>]+>/, " ")
              |> String.replace(~r/[ \t]+/, " ")
              |> String.replace(~r/\n{3,}/, "\n\n")
              |> String.trim()
            end

          _ ->
            ""
        end
      end

    raw
    |> Cennad.AI.Prompts.strip_quoted_reply()
    |> String.slice(0, 14_000)
  end

  defp resolve_translation_provider(user_id) do
    {mod, cfg} = Cennad.AI.Provider.resolve_for_user(user_id)

    cond do
      Map.get(cfg, :disabled) ->
        {:error, "AI is turned off in Settings."}

      Map.get(cfg, :missing_custom_key) ->
        {:error, "Configure an API key for your Custom AI Provider in Settings."}

      Map.get(cfg, :on_device) ->
        if Cennad.AI.Provider.server_llm_available?() do
          {srv_mod, srv_cfg} = Cennad.AI.Provider.resolve(%{})
          {:ok, srv_mod, srv_cfg}
        else
          {:error, "No server AI provider configured for translation."}
        end

      true ->
        {:ok, mod, cfg}
    end
  end

  defp sync_junk_mailbox_transition(user_id, acct, updated, target_cat, junk_box, opts \\ []) do
    allow_move_to_junk? = Keyword.get(opts, :allow_move_to_junk?, true)

    should_move_to_junk? =
      allow_move_to_junk? and target_cat != nil and target_cat.move_to_junk and
        updated.mailbox == "INBOX"

    should_rescue_to_inbox? =
      target_cat != nil and not target_cat.move_to_junk and updated.mailbox == junk_box

    target_mailbox =
      cond do
        should_move_to_junk? -> junk_box
        should_rescue_to_inbox? -> "INBOX"
        true -> nil
      end

    if is_binary(target_mailbox) do
      src_mailbox = updated.mailbox

      result_msg =
        case Mail.move_message_mailbox(user_id, updated, target_mailbox) do
          {:ok, moved} -> moved
          _ -> updated
        end

      if acct && (updated.uid > 0 or is_binary(updated.message_id_header)) do
        run_imap_mutation(user_id, fn ->
          Ingest.sync_imap_move_and_update_uids(
            user_id,
            acct,
            src_mailbox,
            target_mailbox,
            [updated]
          )
        end)
      end

      result_msg
    else
      updated
    end
  end

  def one_click_unsubscribe(conn, %{"id" => msg_id}) do
    user_id = conn.assigns.user_id
    unsub_opts = Application.get_env(:cennad, :unsubscribe_options, [])
    validate_opts = Keyword.take(unsub_opts, [:resolver])
    extra_req_opts = Keyword.get(unsub_opts, :req_options, [])

    with {:ok, _} <- Ecto.UUID.cast(msg_id),
         %Message{unsubscribe_info: %{"url" => url, "one_click" => true}} <-
           Mail.get_message(user_id, msg_id),
         {:ok, target} <- ImageProxy.resolve_validated_public_target(url, validate_opts),
         {:ok, status} <- perform_one_click_unsubscribe(url, target, extra_req_opts) do
      if status in 200..299 do
        json(conn, %{status: "unsubscribed"})
      else
        conn |> put_status(:bad_gateway) |> json(%{error: "unsubscribe_failed"})
      end
    else
      %Message{} ->
        conn |> put_status(:unprocessable_entity) |> json(%{error: "one_click_not_supported"})

      {:error, :private_ip_blocked} ->
        conn |> put_status(:forbidden) |> json(%{error: "unsafe_unsubscribe_url"})

      _ ->
        conn |> put_status(:not_found) |> json(%{error: "not_found"})
    end
  end

  defp perform_one_click_unsubscribe(url, target, extra_req_opts) do
    if Keyword.get(extra_req_opts, :plug) != nil do
      req_opts =
        [
          url: url,
          body: "List-Unsubscribe=One-Click",
          headers: [{"content-type", "application/x-www-form-urlencoded"}],
          receive_timeout: 10_000,
          redirect: false,
          compressed: false
        ] ++ extra_req_opts

      case Req.post(req_opts) do
        {:ok, %Req.Response{status: status}} -> {:ok, status}
        {:error, reason} -> {:error, reason}
      end
    else
      case Cennad.HTTP.PinnedClient.request(:post, target,
             body: "List-Unsubscribe=One-Click",
             headers: [{"content-type", "application/x-www-form-urlencoded"}],
             max_bytes: 65_536,
             receive_timeout: 10_000
           ) do
        {:ok, %{status: status}} -> {:ok, status}
        {:error, reason} -> {:error, reason}
      end
    end
  end

  def send_message(conn, %{"account_id" => account_id} = params) do
    case SMTP.send_email(conn.assigns.user_id, account_id, params) do
      {:ok, result} ->
        conn |> put_status(:accepted) |> json(result)

      {:error, :account_not_found} ->
        conn |> put_status(:not_found) |> json(%{error: "account_not_found"})

      {:error, :unauthorized_sender_identity} ->
        conn
        |> put_status(:unprocessable_entity)
        |> json(%{error: "Selected sender address is not configured for this account."})

      {:error, :recipients_required} ->
        conn
        |> put_status(:unprocessable_entity)
        |> json(%{error: "recipients_required"})

      {:error, :invalid_recipient_address} ->
        conn
        |> put_status(:unprocessable_entity)
        |> json(%{error: "invalid_recipient_address"})

      {:error, :invalid_attachment_base64} ->
        conn
        |> put_status(:unprocessable_entity)
        |> json(%{error: "invalid_attachment_base64"})

      {:error, :invalid_shared_attachment} ->
        conn
        |> put_status(:unprocessable_entity)
        |> json(%{
          error: "One or more shared attachments are invalid, expired, or still uploading."
        })

      {:error, reason} ->
        Logger.warning("SMTP send failed account_id=#{account_id} reason=#{inspect(reason)}")

        conn
        |> put_status(:unprocessable_entity)
        |> json(%{error: "Could not deliver message via your SMTP server."})
    end
  end

  # --- Privacy Telemetry, Blocking Rules & Blind Image Proxy ---

  def privacy_stats(conn, _params) do
    json(conn, Privacy.tracker_stats(conn.assigns.user_id))
  end

  def list_rules(conn, _params) do
    rules =
      Privacy.list_blocking_rules(conn.assigns.user_id)
      |> Enum.map(&serialize_rule/1)

    json(conn, %{rules: rules})
  end

  def create_rule(conn, params) do
    user_id = conn.assigns.user_id

    attrs = %{
      rule_type: params["rule_type"],
      pattern: params["pattern"],
      action: params["action"] || "quarantine"
    }

    case Mail.create_blocking_rule(user_id, attrs) do
      {:ok, rule} ->
        broadcast_rules_updated(user_id)
        conn |> put_status(:created) |> json(%{rule: serialize_rule(rule)})

      {:error, cs} ->
        conn |> put_status(:unprocessable_entity) |> json(%{errors: format_changeset_errors(cs)})
    end
  end

  def delete_rule(conn, %{"id" => rule_id}) do
    user_id = conn.assigns.user_id

    with {:ok, _} <- Ecto.UUID.cast(rule_id),
         :ok <- Privacy.delete_blocking_rule(user_id, rule_id) do
      broadcast_rules_updated(user_id)
      send_resp(conn, 204, "")
    else
      _ -> conn |> put_status(:not_found) |> json(%{error: "not_found"})
    end
  end

  def proxy_image(conn, %{"token" => token}) do
    case ImageProxy.fetch_image(conn.assigns.user_id, token) do
      {:ok, %{content_type: ct, body: bytes}} ->
        conn
        |> put_resp_header("x-content-type-options", "nosniff")
        |> put_resp_header("cache-control", "private, max-age=3600")
        |> put_resp_header("content-security-policy", "default-src 'none'")
        |> put_resp_content_type(ct)
        |> send_resp(200, bytes)

      {:error, :invalid_token} ->
        conn |> put_status(:forbidden) |> json(%{error: "invalid_token"})

      {:error, :private_ip_blocked} ->
        conn |> put_status(:forbidden) |> json(%{error: "private_ip_blocked"})

      {:error, reason}
      when reason in [:image_too_large, :unsupported_media_type, :https_required] ->
        conn |> put_status(:bad_gateway) |> json(%{error: Atom.to_string(reason)})

      {:error, _reason} ->
        conn |> put_status(:bad_gateway) |> json(%{error: "upstream_error"})
    end
  end

  # --- Playbook Management ---

  def get_playbook(conn, _params) do
    pb = Mail.latest_playbook(conn.assigns.user_id)
    json(conn, %{playbook: serialize_playbook(pb)})
  end

  def update_playbook(conn, %{"markdown" => markdown}) when is_binary(markdown) do
    user_id = conn.assigns.user_id

    case Triage.save_manual_playbook(user_id, markdown) do
      {:ok, pb} ->
        broadcast_playbook_updated(user_id, pb)
        json(conn, %{playbook: serialize_playbook(pb)})

      {:error, cs} ->
        conn |> put_status(:unprocessable_entity) |> json(%{errors: format_changeset_errors(cs)})
    end
  end

  def distill_playbook(conn, _params) do
    user_id = conn.assigns.user_id

    case Triage.distill_user_playbook(user_id) do
      {:ok, pb} ->
        broadcast_playbook_updated(user_id, pb)
        json(conn, %{playbook: serialize_playbook(pb)})

      {:error, reason}
      when reason in [:llm_disabled, :insufficient_history, :missing_ai_api_key] ->
        conn |> put_status(:bad_gateway) |> json(%{error: Atom.to_string(reason)})

      {:error, _reason} ->
        conn |> put_status(:bad_gateway) |> json(%{error: "distill_failed"})
    end
  end

  # --- Cross-Device Encrypted Preferences ---

  def get_preferences(conn, _params) do
    json(conn, %{preferences: Accounts.get_preferences(conn.assigns.user_id)})
  end

  def update_preferences(conn, params) do
    case Accounts.patch_preferences(conn.assigns.user_id, params) do
      {:ok, preferences} ->
        json(conn, %{preferences: preferences})

      {:error, %Ecto.Changeset{} = cs} ->
        conn |> put_status(:unprocessable_entity) |> json(%{errors: format_changeset_errors(cs)})

      {:error, msg} when is_binary(msg) ->
        conn |> put_status(:unprocessable_entity) |> json(%{error: msg})

      {:error, _reason} ->
        conn |> put_status(:unprocessable_entity) |> json(%{error: "invalid_preferences"})
    end
  end

  def test_llm(conn, params) do
    user_id = conn.assigns.user_id
    saved_llm = Accounts.get_raw_llm_settings(user_id)

    supplied_key =
      case params["api_key"] do
        k when is_binary(k) -> String.trim(k)
        _ -> ""
      end

    effective_key =
      if supplied_key != "", do: supplied_key, else: Map.get(saved_llm, "api_key")

    probe_cfg = %{
      "provider" => params["provider"] || Map.get(saved_llm, "provider", "openai_compatible"),
      "base_url" => params["base_url"] || Map.get(saved_llm, "base_url"),
      "model" => params["model"] || Map.get(saved_llm, "model"),
      "api_key" => effective_key
    }

    opts = Application.get_env(:cennad, :test_llm_options, [])

    case Cennad.AI.Provider.test_connection(probe_cfg, opts) do
      {:ok, info} ->
        json(conn, Map.put(info, :status, "ok"))

      {:error, human_error} ->
        conn |> put_status(:unprocessable_entity) |> json(%{error: human_error})
    end
  end

  # --- Archive, Trash, Restore, Bulk Flags, Folder Sync, Drafts & Contacts ---

  def move_messages(conn, %{"message_ids" => ids, "destination" => dest})
      when is_list(ids) and dest in ["archive", "trash", "inbox", "restore", "delete_permanent"] do
    user_id = conn.assigns.user_id

    valid_ids =
      ids
      |> Enum.take(100)
      |> Enum.filter(&(is_binary(&1) and match?({:ok, _}, Ecto.UUID.cast(&1))))

    msgs =
      if valid_ids == [] do
        []
      else
        Mail.list_messages_by_ids(user_id, valid_ids)
      end

    accounts_map = Mail.list_mail_accounts(user_id) |> Map.new(&{&1.id, &1})
    categories_map = Mail.list_categories(user_id) |> Map.new(&{&1.id, &1})

    {updated_msgs, imap_ops} =
      Enum.reduce(msgs, {[], []}, fn msg, {acc_msgs, acc_ops} ->
        acct = Map.get(accounts_map, msg.account_id)

        case apply_single_move(user_id, msg, acct, dest) do
          {moved_list, nil} -> {acc_msgs ++ moved_list, acc_ops}
          {moved_list, op} -> {acc_msgs ++ moved_list, [op | acc_ops]}
        end
      end)

    {expunge_ops, move_ops} = Enum.split_with(imap_ops, &(elem(&1, 0) == :expunge))

    if expunge_ops != [] do
      expunge_ops
      |> Enum.group_by(
        fn {:expunge, acct_id, mailbox, _, msg} ->
          uv =
            if is_integer(msg.uid_validity) and msg.uid_validity > 0,
              do: msg.uid_validity,
              else: nil

          {acct_id, mailbox, uv}
        end,
        fn {:expunge, _, _, _, msg} -> msg.uid end
      )
      |> Enum.each(fn {{acct_id, mailbox, uv}, group_uids} ->
        uids = group_uids |> Enum.filter(&(is_integer(&1) and &1 > 0)) |> Enum.uniq()
        acct = Map.get(accounts_map, acct_id)
        trash_name = (acct && acct.trash_mailbox) || "Trash"

        if uids != [] do
          ImapExpungeWorker.dispatch_expunge_uids(user_id, acct_id, mailbox, uids,
            uid_validity: uv,
            include_soft_deleted_trash: mailbox == trash_name
          )
        end
      end)
    end

    if move_ops != [] do
      run_imap_mutation(user_id, fn ->
        move_ops
        |> Enum.group_by(
          fn {:move, acct_id, src, dst, _msg} -> {acct_id, src, dst} end,
          fn {_, _, _, _, msg} -> msg end
        )
        |> Enum.each(fn {{acct_id, src, dst}, group_msgs} ->
          if acct = Map.get(accounts_map, acct_id) do
            Ingest.sync_imap_move_and_update_uids(user_id, acct, src, dst, group_msgs)
          end
        end)
      end)
    end

    serialized_msgs =
      Enum.map(updated_msgs, &Ingest.serialize_message_metadata(&1, categories_map))

    broadcast_mail_synced(user_id, serialized_msgs)

    json(conn, %{
      messages: serialized_msgs
    })
  end

  def bulk_update_flags(conn, %{"message_ids" => ids, "mode" => mode_str, "flags" => flags})
      when is_list(ids) and is_list(flags) do
    user_id = conn.assigns.user_id
    mode = parse_flag_mode(mode_str)

    if not Enum.all?(flags, &Cennad.IMAP.Wire.valid_flag_atom?/1) do
      conn |> put_status(:unprocessable_entity) |> json(%{error: "invalid_imap_flag"})
    else
      valid_ids =
        ids
        |> Enum.take(100)
        |> Enum.filter(&(is_binary(&1) and match?({:ok, _}, Ecto.UUID.cast(&1))))

      msgs =
        if valid_ids == [] do
          []
        else
          Mail.list_messages_by_ids(user_id, valid_ids)
        end

      # Group upstream IMAP UID STORE by {account_id, mailbox} for 1 round-trip per mailbox!
      msgs
      |> Enum.filter(&(&1.uid > 0))
      |> Enum.group_by(&{&1.account_id, &1.mailbox})
      |> Enum.each(fn {{acct_id, mailbox}, group} ->
        _ = Runtime.store_flags(user_id, acct_id, mailbox, Enum.map(group, & &1.uid), mode, flags)
      end)

      categories_map = Mail.list_categories(user_id) |> Map.new(&{&1.id, &1})

      updated_msgs =
        Enum.flat_map(msgs, fn msg ->
          new_flags =
            case mode do
              :add -> Enum.uniq(msg.flags ++ flags)
              :remove -> msg.flags -- flags
              :set -> flags
            end

          case Mail.update_message_by_id(user_id, msg.id, %{flags: new_flags}) do
            {:ok, u} -> [u]
            _ -> []
          end
        end)

      serialized_msgs =
        Enum.map(updated_msgs, &Ingest.serialize_message_metadata(&1, categories_map))

      broadcast_mail_synced(user_id, serialized_msgs)

      json(conn, %{
        messages: serialized_msgs
      })
    end
  end

  def sync_mailbox_folder(conn, %{"folder" => folder})
      when folder in ["sent", "archive", "trash", "junk", "all"] do
    {:ok, synced} = Ingest.sync_mailbox_folder(conn.assigns.user_id, folder)
    json(conn, %{synced: synced})
  end

  def empty_trash(conn, _params) do
    user_id = conn.assigns.user_id
    deleted_msgs = Mail.soft_delete_all_trash_messages(user_id)
    categories_map = Mail.list_categories(user_id) |> Map.new(&{&1.id, &1})
    deleted_acct_ids = MapSet.new(deleted_msgs, & &1.account_id)

    Mail.list_mail_accounts(user_id)
    |> Enum.filter(&(&1.status == "active"))
    |> Enum.each(fn account ->
      ImapExpungeWorker.dispatch_empty_trash(user_id, account.id,
        had_local_trash: MapSet.member?(deleted_acct_ids, account.id)
      )
    end)

    if deleted_msgs != [] do
      serialized =
        deleted_msgs
        |> Enum.take(100)
        |> Enum.map(&Ingest.serialize_message_metadata(&1, categories_map))

      broadcast_mail_synced(user_id, serialized)

      if length(deleted_msgs) > 100 do
        Phoenix.PubSub.broadcast(
          Cennad.PubSub,
          Runtime.user_topic(user_id),
          {:sync_required, %{user_id: user_id, reason: "trash_emptied"}}
        )
      end
    end

    json(conn, %{deleted_count: length(deleted_msgs)})
  end

  def list_drafts(conn, _params) do
    drafts = Mail.list_compose_drafts(conn.assigns.user_id) |> Enum.map(&serialize_draft/1)
    json(conn, %{drafts: drafts})
  end

  def upsert_draft(conn, %{"id" => draft_id, "payload" => payload} = params)
      when is_map(payload) do
    user_id = conn.assigns.user_id

    with {:ok, uuid} <- Ecto.UUID.cast(draft_id),
         {:ok, draft} <- Mail.upsert_compose_draft(user_id, uuid, params["account_id"], payload) do
      serialized = serialize_draft(draft)
      broadcast_drafts_updated(user_id, "upsert", serialized, uuid)
      json(conn, %{draft: serialized})
    else
      _ -> conn |> put_status(:unprocessable_entity) |> json(%{error: "invalid_draft"})
    end
  end

  def delete_draft(conn, %{"id" => draft_id}) do
    user_id = conn.assigns.user_id

    with {:ok, uuid} <- Ecto.UUID.cast(draft_id) do
      Mail.delete_compose_draft(user_id, uuid)
      broadcast_drafts_updated(user_id, "delete", nil, uuid)
      send_resp(conn, 204, "")
    else
      _ -> conn |> put_status(:not_found) |> json(%{error: "not_found"})
    end
  end

  # --- Large File Sharing (S3-Backed Mail Drop) ---

  def init_file_share(conn, params) do
    user_id = conn.assigns.user_id

    case FileShares.init_upload(user_id, params) do
      {:ok, reply} ->
        json(conn, reply)

      {:error, :file_sharing_not_configured} ->
        conn
        |> put_status(:service_unavailable)
        |> json(%{error: "Large file sharing S3 storage is not configured on this server."})

      {:error, :file_too_large} ->
        conn
        |> put_status(:unprocessable_entity)
        |> json(%{error: "File exceeds the maximum allowed shared attachment size."})

      {:error, reason} ->
        conn
        |> put_status(:unprocessable_entity)
        |> json(%{error: "Could not initialize file share: #{inspect(reason)}"})
    end
  end

  def presign_file_share_parts(conn, %{
        "id" => share_id,
        "from_part" => from_part,
        "to_part" => to_part
      }) do
    user_id = conn.assigns.user_id

    case FileShares.presign_parts(user_id, share_id, from_part, to_part) do
      {:ok, part_urls} ->
        json(conn, %{part_urls: part_urls})

      {:error, :not_found} ->
        conn |> put_status(:not_found) |> json(%{error: "not_found"})

      {:error, _reason} ->
        conn
        |> put_status(:unprocessable_entity)
        |> json(%{error: "Could not presign multipart upload range."})
    end
  end

  def presign_file_share_parts(conn, _params) do
    conn
    |> put_status(:unprocessable_entity)
    |> json(%{error: "from_part and to_part are required"})
  end

  def complete_file_share(conn, %{"id" => share_id} = params) do
    user_id = conn.assigns.user_id
    parts = if is_list(params["parts"]), do: params["parts"], else: []

    case FileShares.complete_upload(user_id, share_id, parts) do
      {:ok, share} ->
        json(conn, %{share: FileShares.serialize_share(share)})

      {:error, :not_found} ->
        conn |> put_status(:not_found) |> json(%{error: "not_found"})

      {:error, :not_found_in_storage} ->
        conn
        |> put_status(:unprocessable_entity)
        |> json(%{error: "Uploaded file object was not found in storage."})

      {:error, reason} ->
        conn
        |> put_status(:unprocessable_entity)
        |> json(%{error: "Could not complete upload: #{inspect(reason)}"})
    end
  end

  def abort_file_share(conn, %{"id" => share_id}) do
    case FileShares.abort_upload(conn.assigns.user_id, share_id) do
      {:ok, _share} -> send_resp(conn, 204, "")
      {:error, :not_found} -> conn |> put_status(:not_found) |> json(%{error: "not_found"})
      {:error, _} -> conn |> put_status(:unprocessable_entity) |> json(%{error: "abort_failed"})
    end
  end

  def list_file_shares(conn, _params) do
    shares =
      FileShares.list_shares(conn.assigns.user_id)
      |> Enum.map(&FileShares.serialize_share/1)

    json(conn, %{shares: shares})
  end

  def delete_file_share(conn, %{"id" => share_id}) do
    case FileShares.delete_share(conn.assigns.user_id, share_id) do
      {:ok, _share} -> send_resp(conn, 204, "")
      {:error, :not_found} -> conn |> put_status(:not_found) |> json(%{error: "not_found"})
      {:error, _} -> conn |> put_status(:unprocessable_entity) |> json(%{error: "delete_failed"})
    end
  end

  def list_contacts(conn, _params) do
    contacts = Mail.list_trusted_contact_addresses(conn.assigns.user_id)
    json(conn, %{contacts: contacts})
  end

  def sync_blind_contacts(conn, %{"digests" => digests}) when is_list(digests) do
    decoded =
      digests
      |> Enum.take(10_000)
      |> Enum.reduce([], fn item, acc ->
        with true <- is_binary(item),
             {:ok, bin} when byte_size(bin) == 32 <- Base.decode64(item) do
          [bin | acc]
        else
          _ -> acc
        end
      end)

    device_key =
      case conn.assigns[:token_id] do
        tid when is_binary(tid) and tid != "" -> "token:#{tid}"
        _ -> "default"
      end

    {:ok, result} =
      Mail.replace_device_contact_digests(conn.assigns.user_id, decoded, device_key: device_key)

    json(conn, result)
  end

  # Serializers & helpers

  defp broadcast_mail_synced(user_id, serialized_messages) when is_list(serialized_messages) do
    Enum.each(serialized_messages, fn serialized ->
      Phoenix.PubSub.broadcast(
        Cennad.PubSub,
        Runtime.user_topic(user_id),
        {:mail_synced,
         %{
           user_id: user_id,
           notify_policy: "none",
           message: serialized,
           hydrated: nil
         }}
      )
    end)
  end

  defp broadcast_drafts_updated(user_id, action, draft_payload, draft_id) do
    Phoenix.PubSub.broadcast(
      Cennad.PubSub,
      Runtime.user_topic(user_id),
      {:drafts_updated,
       %{
         user_id: user_id,
         action: action,
         draft: draft_payload,
         draft_id: draft_id
       }}
    )
  end

  defp broadcast_categories_updated(user_id) do
    categories = Mail.list_categories(user_id) |> Enum.map(&serialize_category/1)

    Phoenix.PubSub.broadcast(
      Cennad.PubSub,
      Runtime.user_topic(user_id),
      {:categories_updated, %{user_id: user_id, categories: categories}}
    )
  end

  defp broadcast_accounts_updated(user_id, deleted_account_id \\ nil) do
    accounts = Mail.list_mail_accounts(user_id) |> Enum.map(&serialize_account/1)

    Phoenix.PubSub.broadcast(
      Cennad.PubSub,
      Runtime.user_topic(user_id),
      {:accounts_updated,
       %{
         user_id: user_id,
         accounts: accounts,
         deleted_account_id: deleted_account_id
       }}
    )
  end

  defp broadcast_playbook_updated(user_id, playbook) do
    Phoenix.PubSub.broadcast(
      Cennad.PubSub,
      Runtime.user_topic(user_id),
      {:playbook_updated, %{user_id: user_id, playbook: serialize_playbook(playbook)}}
    )
  end

  defp broadcast_rules_updated(user_id) do
    rules = Privacy.list_blocking_rules(user_id) |> Enum.map(&serialize_rule/1)

    Phoenix.PubSub.broadcast(
      Cennad.PubSub,
      Runtime.user_topic(user_id),
      {:rules_updated, %{user_id: user_id, rules: rules}}
    )
  end

  defp broadcast_sync_required(user_id, reason) do
    Phoenix.PubSub.broadcast(
      Cennad.PubSub,
      Runtime.user_topic(user_id),
      {:sync_required, %{user_id: user_id, reason: reason}}
    )
  end

  defp apply_single_move(_user_id, _msg, nil, _dest), do: {[], nil}

  defp apply_single_move(user_id, msg, acct, "delete_permanent") do
    imap_op = if msg.uid > 0, do: {:expunge, acct.id, msg.mailbox, nil, msg}, else: nil

    case Mail.soft_delete_message(user_id, msg) do
      {:ok, deleted_msg} -> {[deleted_msg], imap_op}
      _ -> {[], nil}
    end
  end

  defp apply_single_move(user_id, msg, acct, dest)
       when dest in ["archive", "trash", "inbox", "restore"] do
    trash_name = acct.trash_mailbox || "Trash"

    target_mailbox =
      case dest do
        "archive" ->
          acct.archive_mailbox || "Archive"

        "trash" ->
          trash_name

        "inbox" ->
          "INBOX"

        "restore" ->
          case msg.previous_mailbox do
            prev when is_binary(prev) and prev != "" and prev != trash_name -> prev
            _ -> "INBOX"
          end
      end

    imap_op =
      if msg.mailbox != target_mailbox and (msg.uid > 0 or is_binary(msg.message_id_header)) do
        {:move, acct.id, msg.mailbox, target_mailbox, msg}
      else
        nil
      end

    case Mail.move_message_mailbox(user_id, msg, target_mailbox,
           record_previous_mailbox: dest == "trash"
         ) do
      {:ok, moved_msg} -> {[moved_msg], imap_op}
      _ -> {[], nil}
    end
  end

  defp run_imap_mutation(user_id, fun) when is_function(fun, 0) do
    if Application.get_env(:cennad, :sync_background_mutations, false) do
      fun.()
    else
      _ = Runtime.async_in_user_tree(user_id, fun)
      :ok
    end
  end

  defp fetch_part_with_self_heal(user_id, %Message{} = msg, part_id) do
    case Runtime.fetch_part(user_id, msg.account_id, msg.mailbox, msg.uid, part_id) do
      {:ok, raw} when is_binary(raw) ->
        {:ok, raw}

      _ ->
        with %Mail.MailAccount{} = account <- Mail.get_mail_account(user_id, msg.account_id),
             {:ok, %{mailbox: found_box, uid: found_uid, uid_validity: found_uv}} <-
               Ingest.locate_message_on_imap(user_id, account, msg),
             {:ok, raw} when is_binary(raw) <-
               Runtime.fetch_part(user_id, account.id, found_box, found_uid, part_id) do
          _ = Mail.update_message_imap_location(user_id, msg.id, found_box, found_uid, found_uv)
          {:ok, raw}
        else
          _ -> {:ok, nil}
        end
    end
  end

  defp fetch_raw_with_self_heal(user_id, %Message{} = msg) do
    Process.flag(:sensitive, true)

    direct =
      if is_integer(msg.uid) and msg.uid > 0 do
        Runtime.hydrate_messages(
          user_id,
          msg.account_id,
          msg.mailbox,
          [msg.uid],
          ["UID", "BODY.PEEK[]"],
          45_000
        )
      else
        {:error, :synthetic_uid}
      end

    case direct do
      {:ok, [%{bodies: %{"BODY[]" => raw}} | _]} when is_binary(raw) ->
        {:ok, raw}

      _ ->
        with %Mail.MailAccount{} = account <- Mail.get_mail_account(user_id, msg.account_id),
             {:ok, %{mailbox: found_box, uid: found_uid, uid_validity: found_uv}} <-
               Ingest.locate_message_on_imap(user_id, account, msg),
             {:ok, [%{bodies: %{"BODY[]" => raw}} | _]} when is_binary(raw) <-
               Runtime.hydrate_messages(
                 user_id,
                 account.id,
                 found_box,
                 [found_uid],
                 ["UID", "BODY.PEEK[]"],
                 45_000
               ) do
          if found_box == msg.mailbox do
            _ = Mail.update_message_imap_location(user_id, msg.id, found_box, found_uid, found_uv)
          end

          {:ok, raw}
        else
          _ -> {:ok, nil}
        end
    end
  end

  defp serialize_draft(draft) do
    %{
      id: draft.id,
      account_id: draft.account_id,
      payload: draft.encrypted_payload || %{},
      sync_seq: draft.sync_seq,
      updated_at: draft.updated_at
    }
  end

  defp bearer_token(conn) do
    case get_req_header(conn, "authorization") do
      ["Bearer " <> token] -> String.trim(token)
      _ -> nil
    end
  end

  defp serialize_account(acc) do
    %{
      id: acc.id,
      label: acc.label,
      email_address: acc.email_address,
      imap_host: acc.imap_host,
      imap_port: acc.imap_port,
      smtp_host: acc.smtp_host,
      smtp_port: acc.smtp_port,
      status: acc.status,
      last_error: acc.last_error,
      backfill_status: acc.backfill_status || "none",
      backfill_pending_count: acc.backfill_pending_count || 0,
      junk_mailbox: acc.junk_mailbox,
      sent_mailbox: acc.sent_mailbox,
      archive_mailbox: acc.archive_mailbox,
      trash_mailbox: acc.trash_mailbox,
      identities: acc.identities || [],
      triage_context: acc.triage_context
    }
  end

  defp serialize_category(cat) do
    %{
      id: cat.id,
      slug: cat.slug,
      name: cat.name,
      icon: cat.icon,
      color: cat.color,
      ai_description: cat.ai_description,
      notify_policy: cat.notify_policy,
      move_to_junk: cat.move_to_junk,
      is_system: cat.is_system,
      sort_order: cat.sort_order
    }
  end

  defp serialize_rule(rule) do
    %{
      id: rule.id,
      rule_type: rule.rule_type,
      pattern: rule.pattern,
      action: rule.action,
      inserted_at: rule.inserted_at
    }
  end

  defp serialize_playbook(nil), do: nil

  defp serialize_playbook(pb) do
    %{
      id: pb.id,
      version: pb.version,
      markdown: pb.encrypted_markdown,
      overrides_since_distill: pb.overrides_since_distill,
      distilled_by_model: pb.distilled_by_model,
      updated_at: pb.updated_at
    }
  end

  defp parse_pos_int(val) when is_integer(val) and val > 0, do: val

  defp parse_pos_int(val) when is_binary(val) do
    case Integer.parse(String.trim(val)) do
      {n, ""} when n > 0 -> n
      _ -> nil
    end
  end

  defp parse_pos_int(_), do: nil

  defp parse_non_neg_int(val, _default) when is_integer(val) and val >= 0, do: val

  defp parse_non_neg_int(val, default) when is_binary(val) do
    case Integer.parse(val) do
      {n, ""} when n >= 0 -> n
      _ -> default
    end
  end

  defp parse_non_neg_int(_, default), do: default

  defp parse_flag_mode("remove"), do: :remove
  defp parse_flag_mode("set"), do: :set
  defp parse_flag_mode(_), do: :add

  defp map_mail_endpoint_error(:ok, _proto, _port), do: :ok

  defp map_mail_endpoint_error({:error, :disallowed_mail_port}, proto, port),
    do: {:error, "Unsupported #{proto} port #{port}."}

  defp map_mail_endpoint_error({:error, :private_ip_blocked}, proto, _port),
    do: {:error, "Private or loopback #{proto} server addresses are not permitted."}

  defp map_mail_endpoint_error({:error, _}, proto, _port),
    do: {:error, "Invalid or unresolvable #{proto} server hostname."}

  defp maybe_put_param(map, _key, nil), do: map
  defp maybe_put_param(map, key, val), do: Map.put(map, key, val)

  defp feedback_target_mailbox("junk", "INBOX", junk_box), do: junk_box
  defp feedback_target_mailbox("keep", current, junk_box) when current == junk_box, do: "INBOX"
  defp feedback_target_mailbox(_verdict, current, _junk_box), do: current

  defp format_changeset_errors(changeset) do
    Ecto.Changeset.traverse_errors(changeset, fn {msg, opts} ->
      Regex.replace(~r"%{(\w+)}", msg, fn _, key ->
        opts |> Keyword.get(String.to_existing_atom(key), key) |> to_string()
      end)
    end)
  end
end
