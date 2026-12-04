defmodule Cennad.Repo.Migrations.AddTriageContextToMailAccounts do
  use Ecto.Migration

  def change do
    alter table(:mail_accounts) do
      add :triage_context, :text
    end
  end
end
