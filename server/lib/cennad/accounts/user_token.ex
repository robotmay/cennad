defmodule Cennad.Accounts.UserToken do
  use Ecto.Schema

  @derive {Inspect, except: [:token_hash, :encrypted_apns_token]}
  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id
  @timestamps_opts [type: :utc_datetime_usec]

  schema "user_tokens" do
    field :token_hash, :binary
    field :context, :string
    field :device_name, :string
    field :encrypted_apns_token, Cennad.Vault.Binary, redact: true
    field :last_used_at, :utc_datetime_usec

    belongs_to :user, Cennad.Accounts.User

    timestamps(updated_at: false)
  end
end
