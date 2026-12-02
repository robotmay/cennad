defmodule Cennad.Triage.TriageExample do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Inspect, except: [:encrypted_summary, :encrypted_embedding]}
  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id
  @timestamps_opts [type: :utc_datetime_usec]

  @verdicts ~w(junk keep)

  schema "triage_examples" do
    field :verdict, :string
    field :category_slug, :string
    field :encrypted_summary, Cennad.Vault.Binary, redact: true
    field :encrypted_embedding, Cennad.Vault.Vector, redact: true

    belongs_to :user, Cennad.Accounts.User

    timestamps(updated_at: false)
  end

  def changeset(example, attrs) do
    example
    |> cast(attrs, [:user_id, :verdict, :category_slug, :encrypted_summary, :encrypted_embedding])
    |> validate_required([:user_id, :verdict, :encrypted_summary, :encrypted_embedding])
    |> validate_inclusion(:verdict, @verdicts)
  end
end
