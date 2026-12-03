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
      :ai_config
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
    |> unique_constraint(:email_address, name: :mail_accounts_user_email_index)
  end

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
