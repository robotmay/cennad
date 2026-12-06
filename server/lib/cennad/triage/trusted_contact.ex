defmodule Cennad.Triage.TrustedContact do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Inspect, except: [:encrypted_email]}
  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id
  @timestamps_opts [type: :utc_datetime_usec]

  @sources ~w(sent reply manual)

  schema "trusted_contacts" do
    field :email_hash, :binary
    field :encrypted_email, Cennad.Vault.Binary, redact: true
    field :source, :string, default: "sent"
    field :last_seen_at, :utc_datetime_usec

    belongs_to :user, Cennad.Accounts.User

    timestamps()
  end

  def changeset(contact, attrs) do
    contact
    |> cast(attrs, [:user_id, :encrypted_email, :source, :last_seen_at])
    |> validate_required([:user_id, :encrypted_email, :source])
    |> update_change(:encrypted_email, &(String.trim(&1) |> String.downcase()))
    |> validate_inclusion(:source, @sources)
    |> put_email_hash()
    |> unique_constraint([:user_id, :email_hash])
  end

  defp put_email_hash(changeset) do
    email = get_field(changeset, :encrypted_email)
    user_id = get_field(changeset, :user_id)

    cond do
      is_binary(email) and email != "" and is_binary(user_id) and user_id != "" ->
        put_change(
          changeset,
          :email_hash,
          Cennad.Vault.tenant_blind_index(user_id, "trusted_contact", email)
        )

      is_binary(email) and email != "" ->
        put_change(changeset, :email_hash, Cennad.Vault.blind_index("trusted_contact", email))

      true ->
        changeset
    end
  end
end
