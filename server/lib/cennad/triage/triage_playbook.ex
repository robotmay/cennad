defmodule Cennad.Triage.TriagePlaybook do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Inspect, except: [:encrypted_markdown]}
  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id
  @timestamps_opts [type: :utc_datetime_usec]

  schema "triage_playbooks" do
    field :version, :integer
    field :encrypted_markdown, Cennad.Vault.Binary, redact: true
    field :overrides_since_distill, :integer, default: 0
    field :distilled_by_model, :string

    belongs_to :user, Cennad.Accounts.User

    timestamps()
  end

  def changeset(playbook, attrs) do
    playbook
    |> cast(attrs, [
      :user_id,
      :version,
      :encrypted_markdown,
      :overrides_since_distill,
      :distilled_by_model
    ])
    |> validate_required([:user_id, :version, :encrypted_markdown])
    |> validate_number(:version, greater_than: 0)
    |> unique_constraint([:user_id, :version])
  end
end
