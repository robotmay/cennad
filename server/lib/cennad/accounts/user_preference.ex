defmodule Cennad.Accounts.UserPreference do
  @moduledoc """
  Per-user cross-device preferences document (`sender_formats`, `general`, etc.),
  encrypted at rest in PostgreSQL via `Cennad.Vault.Map` (`AES-256-GCM`) and isolated
  by `user_id` + PostgreSQL RLS.
  """
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Inspect, except: [:encrypted_settings]}
  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id
  @timestamps_opts [type: :utc_datetime_usec]

  schema "user_preferences" do
    field :version, :integer, default: 1
    field :encrypted_settings, Cennad.Vault.Map, redact: true

    belongs_to :user, Cennad.Accounts.User

    timestamps()
  end

  def changeset(pref, attrs) do
    pref
    |> cast(attrs, [:user_id, :version, :encrypted_settings])
    |> validate_required([:user_id, :version, :encrypted_settings])
    |> validate_number(:version, greater_than_or_equal_to: 1)
    |> unique_constraint(:user_id)
  end
end
