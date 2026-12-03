defmodule Cennad.Repo.Migrations.AddBackfillStatusToMailAccounts do
  use Ecto.Migration

  def change do
    alter table(:mail_accounts) do
      add :backfill_status, :string, default: "none", null: false
      add :backfill_pending_count, :integer, default: 0, null: false
    end
  end
end
