defmodule Cennad.Mail.MailAccount do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Inspect, except: [:encrypted_credentials]}
  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id
  @timestamps_opts [type: :utc_datetime_usec]

  @statuses ~w(active paused error)
  @backfill_statuses ~w(none awaiting_confirmation running completed dismissed)

  schema "mail_accounts" do
    field :label, :string
    field :email_address, :string
    field :imap_host, :string
    field :imap_port, :integer, default: 993
    field :smtp_host, :string
    field :smtp_port, :integer, default: 465
    field :encrypted_credentials, Cennad.Vault.Map, redact: true
    field :status, :string, default: "active"
    field :last_error, :string
    field :inbox_uid_validity, :integer
    field :inbox_last_uid, :integer
    field :backfill_status, :string, default: "none"
    field :backfill_pending_count, :integer, default: 0
    field :junk_mailbox, :string, default: "Junk"
    field :sent_mailbox, :string, default: "Sent"
    field :archive_mailbox, :string, default: "Archive"
    field :trash_mailbox, :string, default: "Trash"
    field :ai_config, :map, default: %{}
    field :identities, {:array, :map}, default: []
    field :triage_context, :string

    belongs_to :user, Cennad.Accounts.User

    timestamps()
  end

  def changeset(account, attrs) do
    account
    |> cast(attrs, [
      :user_id,
      :label,
      :email_address,
      :imap_host,
      :imap_port,
      :smtp_host,
      :smtp_port,
      :encrypted_credentials,
      :status,
      :last_error,
      :inbox_uid_validity,
      :inbox_last_uid,
      :backfill_status,
      :backfill_pending_count,
      :junk_mailbox,
      :sent_mailbox,
      :archive_mailbox,
      :trash_mailbox,
      :ai_config,
      :identities,
      :triage_context
    ])
    |> validate_required([
      :user_id,
      :label,
      :email_address,
      :imap_host,
      :imap_port,
      :smtp_host,
      :smtp_port,
      :encrypted_credentials
    ])
    |> update_change(:email_address, &(String.trim(&1) |> String.downcase()))
    |> validate_format(:email_address, ~r/\A[^\s<>@\r\n\x00]+@[^\s<>@\r\n\x00]+\z/)
    |> validate_no_control_chars([:junk_mailbox, :sent_mailbox, :archive_mailbox, :trash_mailbox])
    |> validate_inclusion(:status, @statuses)
    |> validate_inclusion(:backfill_status, @backfill_statuses)
    |> validate_number(:backfill_pending_count, greater_than_or_equal_to: 0)
    |> validate_number(:imap_port, greater_than: 0, less_than: 65_536)
    |> validate_number(:smtp_port, greater_than: 0, less_than: 65_536)
    |> validate_credentials()
    |> normalize_and_validate_identities()
    |> normalize_triage_context()
    |> unique_constraint(:email_address, name: :mail_accounts_user_email_index)
  end

  @spec formatted_triage_context(%__MODULE__{}) :: String.t() | nil
  def formatted_triage_context(%__MODULE__{} = account) do
    case non_empty_string(account.triage_context) do
      nil ->
        nil

      ctx ->
        addrs =
          case account.identities || [] do
            [] ->
              account.email_address

            list ->
              Enum.map_join(list, ", ", & &1["email"])
          end

        "Account: #{account.label} (#{addrs})\n#{ctx}"
    end
  end

  defp normalize_triage_context(changeset) do
    case get_field(changeset, :triage_context) do
      raw when is_binary(raw) ->
        clean =
          raw
          |> String.replace("\x00", "")
          |> String.trim()
          |> String.slice(0, 1_500)

        put_change(changeset, :triage_context, if(clean == "", do: nil, else: clean))

      _ ->
        changeset
    end
  end

  @email_regex ~r/\A[^\s<>@\r\n\x00]+@[^\s<>@\r\n\x00]+\z/

  @doc """
  Resolves the effective outbound sender identity (`email`, `display_name`, `reply_to`) for
  this account from an outbound request (`identity_id` / `from_address`). Rejects unconfigured
  sender addresses with `{:error, :unauthorized_sender_identity}`.
  """
  @spec resolve_sender_identity(%__MODULE__{}, map()) ::
          {:ok,
           %{
             id: String.t() | nil,
             email: String.t(),
             display_name: String.t(),
             reply_to: String.t() | nil
           }}
          | {:error, :unauthorized_sender_identity}
  def resolve_sender_identity(%__MODULE__{} = account, attrs) when is_map(attrs) do
    identities = account.identities || []
    req_id = non_empty_string(attrs[:identity_id] || attrs["identity_id"])

    req_from =
      case non_empty_string(attrs[:from_address] || attrs["from_address"]) do
        nil -> nil
        addr -> String.downcase(addr)
      end

    cond do
      req_id != nil ->
        case Enum.find(identities, &(to_string(&1["id"] || "") == req_id)) do
          nil -> {:error, :unauthorized_sender_identity}
          matched -> {:ok, format_resolved_identity(matched, account)}
        end

      req_from != nil ->
        cond do
          matched = Enum.find(identities, &(String.downcase(&1["email"] || "") == req_from)) ->
            {:ok, format_resolved_identity(matched, account)}

          String.downcase(account.email_address || "") == req_from ->
            {:ok,
             %{
               id: nil,
               email: account.email_address,
               display_name: account.label,
               reply_to: nil
             }}

          true ->
            {:error, :unauthorized_sender_identity}
        end

      identities != [] ->
        default_id = Enum.find(identities, &(&1["is_default"] == true)) || hd(identities)
        {:ok, format_resolved_identity(default_id, account)}

      true ->
        {:ok,
         %{
           id: nil,
           email: account.email_address,
           display_name: account.label,
           reply_to: nil
         }}
    end
  end

  defp format_resolved_identity(id_map, account) do
    display_name =
      case non_empty_string(id_map["display_name"]) do
        nil -> account.label
        name -> name
      end

    %{
      id: non_empty_string(id_map["id"]),
      email: id_map["email"],
      display_name: display_name,
      reply_to: non_empty_string(id_map["reply_to"])
    }
  end

  defp normalize_and_validate_identities(changeset) do
    case get_field(changeset, :identities) do
      nil ->
        put_change(changeset, :identities, [])

      list when is_list(list) ->
        if length(list) > 50 do
          add_error(changeset, :identities, "cannot exceed 50 identities per account")
        else
          do_normalize_identities(changeset, list)
        end

      _ ->
        add_error(changeset, :identities, "must be a list")
    end
  end

  defp do_normalize_identities(changeset, list) do
    result =
      Enum.reduce_while(list, {:ok, []}, fn entry, {:ok, acc} ->
        if not is_map(entry) do
          {:halt, {:error, "each identity must be an object"}}
        else
          email =
            (entry["email"] || entry[:email] || "")
            |> to_string()
            |> String.trim()
            |> String.downcase()

          display_name =
            (entry["display_name"] || entry[:display_name] || "")
            |> to_string()
            |> String.trim()
            |> String.slice(0, 120)

          reply_to_raw =
            (entry["reply_to"] || entry[:reply_to] || "")
            |> to_string()
            |> String.trim()
            |> String.downcase()

          sig_raw = entry["signature"] || entry[:signature]

          signature =
            if is_binary(sig_raw) do
              trimmed = String.trim(sig_raw)
              if trimmed == "", do: nil, else: String.slice(sig_raw, 0, 1_500)
            else
              nil
            end

          id_val =
            case non_empty_string(entry["id"] || entry[:id]) do
              nil -> Ecto.UUID.generate()
              existing -> String.slice(existing, 0, 120)
            end

          is_default? = (entry["is_default"] || entry[:is_default]) in [true, "true"]

          cond do
            not Regex.match?(@email_regex, email) ->
              {:halt, {:error, "identity email '#{email}' is invalid"}}

            Regex.match?(~r/[\r\n\x00]/, display_name) ->
              {:halt, {:error, "identity display name contains invalid characters"}}

            reply_to_raw != "" and not Regex.match?(@email_regex, reply_to_raw) ->
              {:halt, {:error, "identity reply_to '#{reply_to_raw}' is invalid"}}

            true ->
              clean = %{
                "id" => id_val,
                "display_name" => display_name,
                "email" => email,
                "reply_to" => if(reply_to_raw == "", do: nil, else: reply_to_raw),
                "signature" => signature,
                "is_default" => is_default?
              }

              {:cont, {:ok, [clean | acc]}}
          end
        end
      end)

    case result do
      {:error, reason} ->
        add_error(changeset, :identities, reason)

      {:ok, rev} ->
        deduped =
          rev
          |> Enum.reverse()
          |> Enum.uniq_by(& &1["email"])

        normalized =
          case deduped do
            [] ->
              []

            items ->
              default_idx = Enum.find_index(items, & &1["is_default"]) || 0

              items
              |> Enum.with_index()
              |> Enum.map(fn {item, idx} ->
                Map.put(item, "is_default", idx == default_idx)
              end)
          end

        put_change(changeset, :identities, normalized)
    end
  end

  defp non_empty_string(val) when is_binary(val) do
    trimmed = String.trim(val)
    if trimmed == "", do: nil, else: trimmed
  end

  defp non_empty_string(_), do: nil

  defp validate_credentials(changeset) do
    case get_field(changeset, :encrypted_credentials) do
      %{"username" => u, "password" => p}
      when is_binary(u) and u != "" and is_binary(p) and p != "" ->
        changeset

      _ ->
        add_error(
          changeset,
          :encrypted_credentials,
          "must include non-empty username and password"
        )
    end
  end

  defp validate_no_control_chars(changeset, fields) do
    Enum.reduce(fields, changeset, fn field, cs ->
      validate_change(cs, field, fn _, value ->
        if is_binary(value) and Regex.match?(~r/[\r\n\x00]/, value) do
          [{field, "cannot contain newline or null bytes"}]
        else
          []
        end
      end)
    end)
  end
end
