defmodule Cennad.Mail.ComposeDraft do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Inspect, except: [:encrypted_payload]}
  @primary_key {:id, :binary_id, autogenerate: false}
  @foreign_key_type :binary_id
  @timestamps_opts [type: :utc_datetime_usec]

  schema "compose_drafts" do
    field :encrypted_payload, Cennad.Vault.Map, redact: true
    field :sync_seq, :integer, default: 0
    field :deleted_at, :utc_datetime_usec

    belongs_to :user, Cennad.Accounts.User
    belongs_to :account, Cennad.Mail.MailAccount

    timestamps()
  end

  def changeset(draft, attrs) do
    draft
    |> cast(attrs, [:id, :user_id, :account_id, :encrypted_payload, :sync_seq, :deleted_at])
    |> validate_required([:id, :user_id, :encrypted_payload, :sync_seq])
    |> unique_constraint(:id, name: :compose_drafts_pkey)
  end
end
