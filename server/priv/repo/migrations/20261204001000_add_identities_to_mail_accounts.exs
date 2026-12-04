defmodule Cennad.Repo.Migrations.AddIdentitiesToMailAccounts do
  use Ecto.Migration

  def change do
    alter table(:mail_accounts) do
      add :identities, :jsonb, null: false, default: "[]"
    end
  end
end
