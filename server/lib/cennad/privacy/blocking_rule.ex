defmodule Cennad.Privacy.BlockingRule do
  use Ecto.Schema
  import Ecto.Changeset

  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id
  @timestamps_opts [type: :utc_datetime_usec]

  @rule_types ~w(sender domain tracker_vendor tracker_domain)
  @actions ~w(quarantine delete strip_only)

  schema "blocking_rules" do
    field :rule_type, :string
    field :pattern, :string
    field :action, :string, default: "quarantine"

    belongs_to :user, Cennad.Accounts.User

    timestamps(updated_at: false)
  end

  def changeset(rule, attrs) do
    rule
    |> cast(attrs, [:user_id, :rule_type, :pattern, :action])
    |> validate_required([:user_id, :rule_type, :pattern, :action])
    |> update_change(:pattern, &(String.trim(&1) |> String.downcase()))
    |> validate_inclusion(:rule_type, @rule_types)
    |> validate_inclusion(:action, @actions)
    |> unique_constraint([:user_id, :rule_type, :pattern],
      name: :blocking_rules_unique_pattern_index
    )
  end
end
