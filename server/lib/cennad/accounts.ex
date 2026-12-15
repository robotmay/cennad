defmodule Cennad.Accounts do
  @moduledoc """
  User registration, authentication, API device token lifecycle, and per-user
  monotonic `sync_seq` allocation.
  """
  import Ecto.Query

  alias Cennad.Accounts.{User, UserPreference, UserToken}
  alias Cennad.Mail.Category
  alias Cennad.{Repo, Runtime}

  @api_context "api"
  @token_max_age_days 90

  @spec register_user(map()) :: {:ok, User.t()} | {:error, Ecto.Changeset.t()}
  def register_user(attrs) when is_map(attrs) do
    Repo.transaction(fn ->
      case %User{} |> User.registration_changeset(attrs) |> Repo.insert() do
        {:ok, user} ->
          seed_default_categories!(user.id)
          user

        {:error, changeset} ->
          Repo.rollback(changeset)
      end
    end)
  end

  @spec get_user(Ecto.UUID.t()) :: User.t() | nil
  def get_user(id) when is_binary(id), do: Repo.get(User, id)

  @spec get_user_by_email(String.t()) :: User.t() | nil
  def get_user_by_email(email) when is_binary(email) do
    normalized = email |> String.trim() |> String.downcase()
    Repo.one(from u in User, where: fragment("lower(?)", u.email) == ^normalized)
  end

  @spec authenticate_user(String.t(), String.t()) ::
          {:ok, User.t()} | {:error, :invalid_credentials}
  def authenticate_user(email, password) when is_binary(email) and is_binary(password) do
    case get_user_by_email(email) do
      %User{password_hash: hash} = user ->
        if Bcrypt.verify_pass(password, hash) do
          {:ok, user}
        else
          {:error, :invalid_credentials}
        end

      nil ->
        Bcrypt.no_user_verify()
        {:error, :invalid_credentials}
    end
  end

  @spec valid_apns_token?(term()) :: boolean()
  def valid_apns_token?(token) when is_binary(token) do
    Regex.match?(~r/\A[0-9a-f]{16,200}\z/i, String.trim(token))
  end

  def valid_apns_token?(_), do: false

  @spec issue_api_token(User.t(), keyword()) :: {:ok, String.t(), UserToken.t()}
  def issue_api_token(%User{id: user_id}, opts \\ []) do
    raw_bytes = :crypto.strong_rand_bytes(32)
    encoded_token = Base.url_encode64(raw_bytes, padding: false)
    token_hash = :crypto.hash(:sha256, raw_bytes)

    raw_apns = Keyword.get(opts, :apns_token)

    clean_apns =
      if valid_apns_token?(raw_apns),
        do: raw_apns |> String.trim() |> String.downcase(),
        else: nil

    {:ok, record} =
      Repo.with_tenant(user_id, fn ->
        Repo.insert!(%UserToken{
          user_id: user_id,
          token_hash: token_hash,
          context: @api_context,
          device_name: Keyword.get(opts, :device_name),
          encrypted_apns_token: clean_apns,
          last_used_at: DateTime.utc_now()
        })
      end)

    {:ok, encoded_token, record}
  end

  @spec verify_api_token(String.t()) :: {:ok, User.t()} | :error
  def verify_api_token(encoded_token) when is_binary(encoded_token) do
    case verify_api_token_session(encoded_token) do
      {:ok, user, _token_id} -> {:ok, user}
      :error -> :error
    end
  end

  @spec verify_api_token_session(String.t()) :: {:ok, User.t(), Ecto.UUID.t()} | :error
  def verify_api_token_session(encoded_token) when is_binary(encoded_token) do
    with {:ok, raw_bytes} <- Base.url_decode64(encoded_token, padding: false) do
      token_hash = :crypto.hash(:sha256, raw_bytes)

      query =
        from t in UserToken,
          join: u in assoc(t, :user),
          where:
            t.context == ^@api_context and t.token_hash == ^token_hash and
              t.inserted_at > ago(@token_max_age_days, "day"),
          select: {u, t.id}

      case Repo.one(query, skip_tenant_check: true) do
        {%User{} = user, token_id} -> {:ok, user, token_id}
        nil -> :error
      end
    else
      _ -> :error
    end
  end

  @spec revoke_api_token(String.t()) :: :ok
  def revoke_api_token(encoded_token) when is_binary(encoded_token) do
    case decode_token_hash(encoded_token) do
      {:ok, token_hash} ->
        query =
          from(t in UserToken, where: t.context == ^@api_context and t.token_hash == ^token_hash)

        revoked_ids = Repo.all(from(t in query, select: t.id), skip_tenant_check: true)
        _ = Repo.delete_all(query, skip_tenant_check: true)
        disconnect_revoked_sockets(revoked_ids)
        :ok

      :error ->
        :ok
    end
  end

  @spec update_apns_token(String.t(), String.t(), String.t() | nil) ::
          :ok | {:error, :not_found | :invalid_apns_token}
  def update_apns_token(encoded_token, apns_token_hex, device_name \\ nil)
      when is_binary(encoded_token) and is_binary(apns_token_hex) do
    clean_hex = apns_token_hex |> String.trim() |> String.downcase()

    if not valid_apns_token?(clean_hex) do
      {:error, :invalid_apns_token}
    else
      with {:ok, token_hash} <- decode_token_hash(encoded_token),
           %UserToken{} = rec <-
             Repo.one(
               from(t in UserToken,
                 where: t.context == ^@api_context and t.token_hash == ^token_hash
               ),
               skip_tenant_check: true
             ) do
        changes =
          %{
            encrypted_apns_token: clean_hex,
            last_used_at: DateTime.utc_now()
          }
          |> then(fn map ->
            if is_binary(device_name) and String.trim(device_name) != "",
              do: Map.put(map, :device_name, String.trim(device_name)),
              else: map
          end)

        {:ok, _} =
          Repo.with_tenant(rec.user_id, fn ->
            rec
            |> Ecto.Changeset.change(changes)
            |> Repo.update!()
          end)

        :ok
      else
        _ -> {:error, :not_found}
      end
    end
  end

  @spec list_apns_tokens_for_user(Ecto.UUID.t()) :: [%{id: Ecto.UUID.t(), apns_token: String.t()}]
  def list_apns_tokens_for_user(user_id) when is_binary(user_id) do
    {:ok, tokens} =
      Repo.with_tenant(user_id, fn ->
        from(t in UserToken,
          where:
            t.context == ^@api_context and
              not is_nil(t.encrypted_apns_token) and
              t.inserted_at > ago(@token_max_age_days, "day")
        )
        |> Repo.all(user_id: user_id)
        |> Enum.flat_map(fn t ->
          case t.encrypted_apns_token do
            hex when is_binary(hex) and hex != "" -> [%{id: t.id, apns_token: hex}]
            _ -> []
          end
        end)
      end)

    tokens
  end

  @spec clear_apns_token_by_token_id(Ecto.UUID.t()) :: :ok
  def clear_apns_token_by_token_id(token_id) when is_binary(token_id) do
    if rec = Repo.get(UserToken, token_id, skip_tenant_check: true) do
      rec
      |> Ecto.Changeset.change(%{encrypted_apns_token: nil})
      |> Repo.update!()
    end

    :ok
  end

  @spec list_active_sessions(Ecto.UUID.t(), String.t() | nil) :: [map()]
  def list_active_sessions(user_id, current_encoded_token \\ nil) when is_binary(user_id) do
    current_hash =
      case current_encoded_token && decode_token_hash(current_encoded_token) do
        {:ok, h} -> h
        _ -> nil
      end

    {:ok, sessions} =
      Repo.with_tenant(user_id, fn ->
        from(t in UserToken,
          where:
            t.context == ^@api_context and
              t.inserted_at > ago(@token_max_age_days, "day"),
          order_by: [desc: t.last_used_at, desc: t.inserted_at]
        )
        |> Repo.all(user_id: user_id)
        |> Enum.map(fn t ->
          %{
            id: t.id,
            device_name: t.device_name || "Cennad Client",
            has_push_token: is_binary(t.encrypted_apns_token) and t.encrypted_apns_token != "",
            is_current: current_hash != nil and t.token_hash == current_hash,
            last_used_at: t.last_used_at,
            inserted_at: t.inserted_at
          }
        end)
      end)

    sessions
  end

  @spec revoke_session_by_id(Ecto.UUID.t(), Ecto.UUID.t()) :: :ok | {:error, :not_found}
  def revoke_session_by_id(user_id, session_id)
      when is_binary(user_id) and is_binary(session_id) do
    {:ok, {deleted, revoked_ids}} =
      Repo.with_tenant(user_id, fn ->
        query =
          from(t in UserToken,
            where: t.id == ^session_id and t.context == ^@api_context
          )

        revoked_ids = Repo.all(from(t in query, select: t.id), user_id: user_id)
        {deleted, _} = Repo.delete_all(query, user_id: user_id)
        {deleted, revoked_ids}
      end)

    disconnect_revoked_sockets(revoked_ids)

    if deleted > 0, do: :ok, else: {:error, :not_found}
  end

  @spec change_user_password(User.t(), String.t(), String.t(), String.t() | nil) ::
          {:ok, User.t()} | {:error, :invalid_current_password | Ecto.Changeset.t()}
  def change_user_password(
        %User{} = user,
        current_password,
        new_password,
        keep_encoded_token \\ nil
      )
      when is_binary(current_password) and is_binary(new_password) do
    if not Bcrypt.verify_pass(current_password, user.password_hash) do
      {:error, :invalid_current_password}
    else
      Repo.with_tenant(user.id, fn ->
        case user |> User.password_changeset(%{password: new_password}) |> Repo.update() do
          {:ok, updated_user} ->
            query =
              case keep_encoded_token && decode_token_hash(keep_encoded_token) do
                {:ok, keep_hash} ->
                  from(t in UserToken, where: t.token_hash != ^keep_hash)

                _ ->
                  from(t in UserToken)
              end

            revoked_ids = Repo.all(from(t in query, select: t.id), user_id: user.id)
            _ = Repo.delete_all(query, user_id: user.id)
            {updated_user, revoked_ids}

          {:error, cs} ->
            Repo.rollback(cs)
        end
      end)
      |> case do
        {:ok, {updated_user, revoked_ids}} ->
          disconnect_revoked_sockets(revoked_ids)
          {:ok, updated_user}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  @doc """
  Verifies the user's password, stops their runtime workers, deletes their user record
  (cascading all tenant metadata), disconnects active sockets, and purges S3 shares.
  """
  @spec delete_user_account(User.t(), String.t()) :: :ok | {:error, :invalid_password}
  def delete_user_account(%User{} = user, password) when is_binary(password) do
    if not Bcrypt.verify_pass(password, user.password_hash) do
      {:error, :invalid_password}
    else
      {:ok, {token_ids, object_keys}} =
        Repo.with_tenant(user.id, fn ->
          tids = Repo.all(from(t in UserToken, select: t.id), user_id: user.id)

          keys =
            Repo.all(
              from(s in Cennad.FileShares.SharedAttachment,
                where: not is_nil(s.object_key) and s.object_key != "",
                select: s.object_key
              ),
              user_id: user.id
            )

          {tids, keys}
        end)

      _ = Runtime.stop_user(user.id)
      {:ok, _} = Repo.delete(user)
      disconnect_revoked_sockets(token_ids)

      if Cennad.Storage.configured?() do
        for key <- object_keys do
          _ = Cennad.Storage.delete_object(key)
        end
      end

      :ok
    end
  end

  defp disconnect_revoked_sockets([]), do: :ok

  defp disconnect_revoked_sockets(token_ids) do
    for tid <- token_ids do
      _ = CennadWeb.Endpoint.broadcast("user_socket:#{tid}", "disconnect", %{})
    end

    :ok
  end

  defp decode_token_hash(encoded_token) when is_binary(encoded_token) do
    case Base.url_decode64(String.trim(encoded_token), padding: false) do
      {:ok, raw_bytes} -> {:ok, :crypto.hash(:sha256, raw_bytes)}
      _ -> :error
    end
  end

  @doc """
  Atomically increments and returns the user's next monotonic sync sequence number.
  """
  @spec next_sync_seq!(Ecto.UUID.t()) :: pos_integer()
  def next_sync_seq!(user_id) when is_binary(user_id) do
    {:ok, bin_uuid} = Ecto.UUID.dump(user_id)

    %{rows: [[seq]]} =
      Repo.query!(
        "UPDATE users SET next_sync_seq = next_sync_seq + 1, updated_at = NOW() WHERE id = $1 RETURNING next_sync_seq",
        [bin_uuid]
      )

    seq
  end

  # --- Encrypted Cross-Device User Preferences ---

  @max_sender_format_entries 5_000
  @max_general_entries 250
  @max_bucket_watermark_entries 250

  @default_backfill_classify_days 90

  @spec get_preferences(Ecto.UUID.t()) :: map()
  def get_preferences(user_id) when is_binary(user_id) do
    {:ok, result} =
      Repo.with_tenant(user_id, fn ->
        case Repo.one(from(p in UserPreference), user_id: user_id) do
          %UserPreference{} = pref ->
            serialize_preference(pref)

          nil ->
            %{
              version: 0,
              sender_formats: %{},
              general: %{},
              bucket_watermarks: %{},
              llm: serialize_llm_settings(%{})
            }
        end
      end)

    result
  end

  @doc """
  Returns the raw decrypted `"llm"` settings map (including `"api_key"` if configured)
  exclusively for internal server-side `Cennad.AI.Provider` resolution. Never send the raw
  output of this function over HTTP or WebSockets; use `get_preferences/1` instead.
  """
  @spec get_raw_llm_settings(Ecto.UUID.t()) :: map()
  def get_raw_llm_settings(user_id) when is_binary(user_id) do
    {:ok, result} =
      Repo.with_tenant(user_id, fn ->
        case Repo.one(from(p in UserPreference), user_id: user_id) do
          %UserPreference{encrypted_settings: %{"llm" => llm}} when is_map(llm) -> llm
          _ -> %{}
        end
      end)

    result
  end

  @doc """
  Returns the user's configured backfill classification cap in days (`90` by default, or `0`
  when unlimited classification of all historical mail is selected).
  """
  @spec backfill_classify_days(Ecto.UUID.t()) :: non_neg_integer()
  def backfill_classify_days(user_id) when is_binary(user_id) do
    general = get_preferences(user_id)[:general] || %{}

    case Map.get(general, "backfill_classify_days") do
      val when is_binary(val) ->
        case Integer.parse(String.trim(val)) do
          {0, ""} -> 0
          {n, ""} when n > 0 and n <= 3650 -> n
          _ -> @default_backfill_classify_days
        end

      val when is_integer(val) and val >= 0 and val <= 3650 ->
        val

      _ ->
        @default_backfill_classify_days
    end
  end

  @doc """
  Returns the user's configured global AI triage context applied across all connected accounts,
  or `nil` when unset or blank.
  """
  @spec global_triage_context(Ecto.UUID.t()) :: String.t() | nil
  def global_triage_context(user_id) when is_binary(user_id) do
    case get_preferences(user_id) |> Map.get(:general, %{}) |> Map.get("global_triage_context") do
      val when is_binary(val) ->
        trimmed = String.trim(val)
        if trimmed == "", do: nil, else: String.slice(trimmed, 0, 1_500)

      _ ->
        nil
    end
  end

  @doc """
  Atomically deep-merges a partial preferences update (`sender_formats`, `general`,
  `bucket_watermarks`, and/or `llm`) into the user's AES-256-GCM encrypted preferences
  document, bumps `version` + `sync_seq`, and broadcasts `"preferences_updated"` over the
  user's live channel.
  """
  @spec patch_preferences(Ecto.UUID.t(), map()) :: {:ok, map()} | {:error, term()}
  def patch_preferences(user_id, patch) when is_binary(user_id) and is_map(patch) do
    result =
      Repo.with_tenant(user_id, fn ->
        {:ok, bin_uid} = Ecto.UUID.dump(user_id)
        Repo.query!("SELECT id FROM users WHERE id = $1 FOR UPDATE", [bin_uid])

        existing =
          from(p in UserPreference, lock: "FOR UPDATE")
          |> Repo.one(user_id: user_id)

        prev_settings =
          (existing && existing.encrypted_settings) ||
            %{
              "sender_formats" => %{},
              "general" => %{},
              "bucket_watermarks" => %{},
              "llm" => %{}
            }

        merged_sender_formats =
          prev_settings
          |> Map.get("sender_formats", %{})
          |> merge_sender_formats(
            Map.get(patch, "sender_formats") || Map.get(patch, :sender_formats)
          )

        merged_general =
          prev_settings
          |> Map.get("general", %{})
          |> merge_general_settings(Map.get(patch, "general") || Map.get(patch, :general))

        merged_watermarks =
          prev_settings
          |> Map.get("bucket_watermarks", %{})
          |> merge_bucket_watermarks(
            Map.get(patch, "bucket_watermarks") || Map.get(patch, :bucket_watermarks)
          )

        case merge_llm_settings(
               Map.get(prev_settings, "llm", %{}),
               Map.get(patch, "llm") || Map.get(patch, :llm)
             ) do
          {:error, reason} ->
            Repo.rollback(reason)

          {:ok, merged_llm} ->
            next_version = if existing, do: existing.version + 1, else: 1
            _seq = next_sync_seq!(user_id)

            attrs = %{
              user_id: user_id,
              version: next_version,
              encrypted_settings: %{
                "sender_formats" => merged_sender_formats,
                "general" => merged_general,
                "bucket_watermarks" => merged_watermarks,
                "llm" => merged_llm
              }
            }

            target = existing || %UserPreference{}

            case target
                 |> UserPreference.changeset(attrs)
                 |> Repo.insert_or_update(user_id: user_id) do
              {:ok, saved} -> serialize_preference(saved)
              {:error, cs} -> Repo.rollback(cs)
            end
        end
      end)

    case result do
      {:ok, serialized} ->
        Phoenix.PubSub.broadcast(
          Cennad.PubSub,
          Runtime.user_topic(user_id),
          {:preferences_updated, %{user_id: user_id, preferences: serialized}}
        )

        {:ok, serialized}

      other ->
        other
    end
  end

  defp serialize_preference(%UserPreference{version: version, encrypted_settings: raw}) do
    map = raw || %{}

    %{
      version: version,
      sender_formats: Map.get(map, "sender_formats", %{}),
      general: Map.get(map, "general", %{}),
      bucket_watermarks: Map.get(map, "bucket_watermarks", %{}),
      llm: serialize_llm_settings(Map.get(map, "llm", %{}))
    }
  end

  defp serialize_llm_settings(raw_llm) when is_map(raw_llm) do
    api_key = Map.get(raw_llm, "api_key")
    has_key? = is_binary(api_key) and String.trim(api_key) != ""
    server_available? = Cennad.AI.Provider.server_llm_available?()

    effective_mode =
      case Map.get(raw_llm, "mode") do
        m when m in ["custom", "disabled", "on_device"] -> m
        "server_default" -> if server_available?, do: "server_default", else: "on_device"
        _ -> Cennad.AI.Provider.default_mode()
      end

    hint =
      if has_key? do
        trimmed = String.trim(api_key)
        suffix = String.slice(trimmed, max(String.length(trimmed) - 4, 0), 4)
        "••••" <> suffix
      else
        nil
      end

    %{
      mode: effective_mode,
      provider: Map.get(raw_llm, "provider", "openai_compatible"),
      base_url: Map.get(raw_llm, "base_url", ""),
      model: Map.get(raw_llm, "model", ""),
      embedding_model: Map.get(raw_llm, "embedding_model", ""),
      has_api_key: has_key?,
      api_key_hint: hint,
      server_llm_available: server_available?
    }
  end

  defp serialize_llm_settings(_), do: serialize_llm_settings(%{})

  defp merge_bucket_watermarks(current, incoming) when is_map(incoming) do
    Enum.reduce(incoming, current || %{}, fn {raw_key, raw_ts}, acc ->
      key = raw_key |> to_string() |> String.trim()
      parsed_ts = parse_watermark_ts(raw_ts)

      cond do
        key == "" or byte_size(key) > 128 or is_nil(parsed_ts) or parsed_ts < 0 ->
          acc

        map_size(acc) >= @max_bucket_watermark_entries and not Map.has_key?(acc, key) ->
          acc

        true ->
          existing_ts = parse_watermark_ts(Map.get(acc, key)) || 0.0
          Map.put(acc, key, max(existing_ts, parsed_ts))
      end
    end)
  end

  defp merge_bucket_watermarks(current, _), do: current || %{}

  defp parse_watermark_ts(n) when is_float(n), do: n
  defp parse_watermark_ts(n) when is_integer(n), do: n * 1.0

  defp parse_watermark_ts(s) when is_binary(s) do
    case Float.parse(String.trim(s)) do
      {f, ""} -> f
      _ -> nil
    end
  end

  defp parse_watermark_ts(_), do: nil

  defp merge_llm_settings(current, nil), do: {:ok, current || %{}}

  defp merge_llm_settings(current, incoming) when is_map(incoming) do
    base = current || %{}
    server_available? = Cennad.AI.Provider.server_llm_available?()
    default_mode = Cennad.AI.Provider.default_mode()

    base_mode =
      case Map.get(base, "mode") do
        m when m in ["custom", "disabled", "on_device"] -> m
        "server_default" -> if server_available?, do: "server_default", else: "on_device"
        _ -> default_mode
      end

    mode =
      case Map.get(incoming, "mode") || Map.get(incoming, :mode) do
        m when m in ["custom", "disabled", "on_device"] -> m
        "server_default" -> if server_available?, do: "server_default", else: "on_device"
        _ -> base_mode
      end

    provider =
      case Map.get(incoming, "provider") || Map.get(incoming, :provider) do
        p when p in ["openai_compatible", "anthropic"] -> p
        nil -> Map.get(base, "provider", "openai_compatible")
        _ -> Map.get(base, "provider", "openai_compatible")
      end

    base_url =
      case fetch_optional_string(incoming, "base_url", :base_url) do
        {:set, v} -> String.slice(v, 0, 512)
        :unchanged -> Map.get(base, "base_url", "")
      end

    model =
      case fetch_optional_string(incoming, "model", :model) do
        {:set, v} -> String.slice(v, 0, 160)
        :unchanged -> Map.get(base, "model", "")
      end

    embedding_model =
      case fetch_optional_string(incoming, "embedding_model", :embedding_model) do
        {:set, v} -> String.slice(v, 0, 160)
        :unchanged -> Map.get(base, "embedding_model", "")
      end

    clear_key? =
      (Map.get(incoming, "clear_api_key") || Map.get(incoming, :clear_api_key)) in [true, "true"]

    api_key =
      cond do
        clear_key? ->
          nil

        match?({:set, k} when k != "", fetch_optional_string(incoming, "api_key", :api_key)) ->
          {:set, k} = fetch_optional_string(incoming, "api_key", :api_key)
          String.slice(k, 0, 512)

        true ->
          Map.get(base, "api_key")
      end

    enforce_ssrf? = not Application.get_env(:cennad, :allow_local_mail_endpoints, false)

    if mode == "custom" and base_url != "" and enforce_ssrf? and
         Cennad.Privacy.ImageProxy.validate_public_url(base_url) != :ok do
      {:error, "Custom LLM Base URL must be a public https:// endpoint on port 443."}
    else
      updated =
        %{
          "mode" => mode,
          "provider" => provider,
          "base_url" => base_url,
          "model" => model,
          "embedding_model" => embedding_model
        }
        |> then(fn m ->
          if is_binary(api_key) and api_key != "", do: Map.put(m, "api_key", api_key), else: m
        end)

      {:ok, updated}
    end
  end

  defp merge_llm_settings(current, _), do: {:ok, current || %{}}

  defp fetch_optional_string(map, str_key, atom_key) do
    cond do
      Map.has_key?(map, str_key) ->
        val = Map.get(map, str_key)
        if is_nil(val), do: {:set, ""}, else: {:set, String.trim(to_string(val))}

      Map.has_key?(map, atom_key) ->
        val = Map.get(map, atom_key)
        if is_nil(val), do: {:set, ""}, else: {:set, String.trim(to_string(val))}

      true ->
        :unchanged
    end
  end

  defp merge_sender_formats(current, incoming) when is_map(incoming) do
    Enum.reduce(incoming, current || %{}, fn {raw_sender, raw_mode}, acc ->
      key = raw_sender |> to_string() |> String.trim() |> String.downcase()

      cond do
        key == "" or byte_size(key) > 320 ->
          acc

        raw_mode in ["plain", true] ->
          if map_size(acc) < @max_sender_format_entries or Map.has_key?(acc, key) do
            Map.put(acc, key, "plain")
          else
            acc
          end

        raw_mode in ["html", false] ->
          if map_size(acc) < @max_sender_format_entries or Map.has_key?(acc, key) do
            Map.put(acc, key, "html")
          else
            acc
          end

        raw_mode in [nil, "", "default"] ->
          Map.delete(acc, key)

        true ->
          acc
      end
    end)
  end

  defp merge_sender_formats(current, _), do: current || %{}

  defp merge_general_settings(current, incoming) when is_map(incoming) do
    Enum.reduce(incoming, current || %{}, fn {raw_key, raw_val}, acc ->
      key = raw_key |> to_string() |> String.trim()

      cond do
        key == "" or byte_size(key) > 128 ->
          acc

        is_nil(raw_val) ->
          Map.delete(acc, key)

        is_binary(raw_val) or is_boolean(raw_val) or is_number(raw_val) ->
          str_val = to_string(raw_val)

          if byte_size(str_val) <= 4_096 and
               (map_size(acc) < @max_general_entries or Map.has_key?(acc, key)) do
            Map.put(acc, key, str_val)
          else
            acc
          end

        true ->
          acc
      end
    end)
  end

  defp merge_general_settings(current, _), do: current || %{}

  defp seed_default_categories!(user_id) do
    for attrs <- Category.default_definitions() do
      %Category{}
      |> Category.changeset(Map.put(attrs, :user_id, user_id))
      |> Repo.insert!(user_id: user_id)
    end
  end
end
