defmodule Cennad.Repo.Migrations.AddMailboxesAndComposeDrafts do
  use Ecto.Migration

  def up do
    alter table(:mail_accounts) do
      add :archive_mailbox, :string, null: false, default: "Archive"
      add :trash_mailbox, :string, null: false, default: "Trash"
    end

    create table(:compose_drafts, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :user_id, references(:users, type: :binary_id, on_delete: :delete_all), null: false
      add :account_id, references(:mail_accounts, type: :binary_id, on_delete: :nilify_all)
      add :encrypted_payload, :binary, null: false
      add :sync_seq, :bigint, null: false, default: 0
      add :deleted_at, :utc_datetime_usec

      timestamps(type: :utc_datetime_usec)
    end

    create index(:compose_drafts, [:user_id, :updated_at])

    execute "GRANT SELECT, INSERT, UPDATE, DELETE ON compose_drafts TO cennad_tenant"
    execute "ALTER TABLE compose_drafts ENABLE ROW LEVEL SECURITY"
    execute "ALTER TABLE compose_drafts FORCE ROW LEVEL SECURITY"

    execute """
    CREATE POLICY compose_drafts_base_allow ON compose_drafts
      FOR ALL
      TO PUBLIC
      USING (true)
      WITH CHECK (true)
    """

    execute """
    CREATE POLICY compose_drafts_tenant_isolation ON compose_drafts
      AS RESTRICTIVE
      FOR ALL
      TO PUBLIC
      USING (
        current_user <> 'cennad_tenant'
        OR user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
      )
      WITH CHECK (
        current_user <> 'cennad_tenant'
        OR user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
      )
    """
  end

  def down do
    execute "DROP TABLE IF EXISTS compose_drafts CASCADE"

    alter table(:mail_accounts) do
      remove :archive_mailbox
      remove :trash_mailbox
    end
  end
end
