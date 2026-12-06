defmodule Cennad.Triage.DeviceContactDigest do
  @moduledoc """
  Zero-plaintext blind contact digest synced from Apple Contacts (`CNContactStore`).

  Stores ONLY a per-user HMAC-SHA256 32-byte digest (`email_digest`) — never contact names,
  phone numbers, photos, or plaintext email addresses.
  """
  use Ecto.Schema
  import Ecto.Changeset

  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id
  @timestamps_opts [type: :utc_datetime_usec, updated_at: false]

  schema "device_contact_digests" do
    field :email_digest, :binary
    field :device_key, :string, default: "default"

    belongs_to :user, Cennad.Accounts.User

    timestamps()
  end

  def changeset(digest_record, attrs) do
    digest_record
    |> cast(attrs, [:user_id, :email_digest, :device_key])
    |> validate_required([:user_id, :email_digest, :device_key])
    |> validate_change(:email_digest, fn :email_digest, bin ->
      if is_binary(bin) and byte_size(bin) == 32 do
        []
      else
        [email_digest: "must be an exact 32-byte HMAC-SHA256 digest"]
      end
    end)
    |> unique_constraint([:user_id, :device_key, :email_digest])
  end
end
