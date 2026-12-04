defmodule Cennad.Mail.Message do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Inspect, except: [:encrypted_envelope, :ai_reasoning_encrypted]}
  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id
  @timestamps_opts [type: :utc_datetime_usec]

  @priorities ~w(urgent normal low)
  @triage_statuses ~w(pending triaged manual classified skipped_age_cap search_discovered awaiting_device_ai)

  schema "messages" do
    field :mailbox, :string
    field :previous_mailbox, :string
    field :uid, :integer
    field :uid_validity, :integer
    field :message_id_header, :string
    field :thread_key, :string
    field :flags, {:array, :string}, default: []
    field :internal_date, :utc_datetime
    field :size_bytes, :integer
    field :has_attachments, :boolean, default: false
    field :encrypted_envelope, Cennad.Vault.Map, redact: true
    field :priority, :string, default: "normal"
    field :spam_score, :float
    field :triage_status, :string, default: "pending"
    field :ai_model, :string
    field :ai_reasoning_encrypted, Cennad.Vault.Binary, redact: true
    field :provenance, :map, default: %{}
    field :tracker_count, :integer, default: 0
    field :unsubscribe_info, :map, default: %{}
    field :sync_seq, :integer
    field :deleted_at, :utc_datetime_usec

    belongs_to :user, Cennad.Accounts.User
    belongs_to :account, Cennad.Mail.MailAccount
    belongs_to :category, Cennad.Mail.Category

    timestamps()
  end

  def changeset(message, attrs) do
    message
    |> cast(attrs, [
      :user_id,
      :account_id,
      :category_id,
      :mailbox,
      :previous_mailbox,
      :uid,
      :uid_validity,
      :message_id_header,
      :thread_key,
      :flags,
      :internal_date,
      :size_bytes,
      :has_attachments,
      :encrypted_envelope,
      :priority,
      :spam_score,
      :triage_status,
      :ai_model,
      :ai_reasoning_encrypted,
      :provenance,
      :tracker_count,
      :unsubscribe_info,
      :sync_seq,
      :deleted_at
    ])
    |> validate_required([
      :user_id,
      :account_id,
      :mailbox,
      :uid,
      :uid_validity,
      :encrypted_envelope,
      :sync_seq
    ])
    |> validate_inclusion(:priority, @priorities)
    |> validate_inclusion(:triage_status, @triage_statuses)
    |> clamp_string_fields()
    |> unique_constraint([:user_id, :account_id, :mailbox, :uid_validity, :uid],
      name: :messages_unique_imap_uid_index
    )
  end

  defp clamp_string_fields(changeset) do
    changeset
    |> clamp_field(:message_id_header, 255)
    |> clamp_field(:mailbox, 255)
    |> clamp_field(:previous_mailbox, 255)
    |> clamp_field(:ai_model, 255)
    |> clamp_thread_key()
  end

  defp clamp_field(changeset, field, max_bytes) do
    case get_change(changeset, field) do
      val when is_binary(val) ->
        if byte_size(val) > max_bytes do
          put_change(changeset, field, safe_utf8_truncate(val, max_bytes))
        else
          changeset
        end

      _ ->
        changeset
    end
  end

  defp clamp_thread_key(changeset) do
    case get_change(changeset, :thread_key) do
      val when is_binary(val) ->
        if byte_size(val) > 240 do
          hashed = "sha256:" <> Base.encode16(:crypto.hash(:sha256, val), case: :lower)
          put_change(changeset, :thread_key, hashed)
        else
          changeset
        end

      _ ->
        changeset
    end
  end

  defp safe_utf8_truncate(value, max_bytes) when is_binary(value) and max_bytes > 0 do
    value
    |> String.graphemes()
    |> Enum.reduce_while({"", 0}, fn g, {acc, bytes} ->
      gb = byte_size(g)
      if bytes + gb <= max_bytes, do: {:cont, {acc <> g, bytes + gb}}, else: {:halt, {acc, bytes}}
    end)
    |> elem(0)
  end
end
