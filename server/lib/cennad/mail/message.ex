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
    |> unique_constraint([:user_id, :account_id, :mailbox, :uid_validity, :uid],
      name: :messages_unique_imap_uid_index
    )
  end
end
