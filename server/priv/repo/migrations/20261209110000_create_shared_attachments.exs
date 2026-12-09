defmodule Cennad.Repo.Migrations.CreateSharedAttachments do
  use Ecto.Migration

  def up do
    create table(:shared_attachments, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :user_id, references(:users, type: :binary_id, on_delete: :delete_all), null: false
      add :token, :string, null: false
      add :object_key, :string, null: false
      add :filename, :string, null: false
      add :content_type, :string, null: false, default: "application/octet-stream"
      add :size_bytes, :bigint, null: false
      add :upload_mode, :string, null: false, default: "single"
      add :upload_id, :string
      add :status, :string, null: false, default: "uploading"
      add :download_count, :integer, null: false, default: 0
      add :expires_at, :utc_datetime, null: false
      add :completed_at, :utc_datetime

      timestamps(type: :utc_datetime)
    end

    create unique_index(:shared_attachments, [:token])
    create index(:shared_attachments, [:user_id, :inserted_at])
    create index(:shared_attachments, [:status, :expires_at])

    execute "GRANT SELECT, INSERT, UPDATE, DELETE ON shared_attachments TO cennad_tenant"
    execute "ALTER TABLE shared_attachments ENABLE ROW LEVEL SECURITY"
    execute "ALTER TABLE shared_attachments FORCE ROW LEVEL SECURITY"

    execute """
    CREATE POLICY shared_attachments_base_allow ON shared_attachments
      FOR ALL
      TO PUBLIC
      USING (true)
      WITH CHECK (true)
    """

    execute """
    CREATE POLICY shared_attachments_tenant_isolation ON shared_attachments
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
    execute "DROP POLICY IF EXISTS shared_attachments_tenant_isolation ON shared_attachments"
    execute "DROP POLICY IF EXISTS shared_attachments_base_allow ON shared_attachments"
    execute "ALTER TABLE shared_attachments NO FORCE ROW LEVEL SECURITY"
    execute "ALTER TABLE shared_attachments DISABLE ROW LEVEL SECURITY"
    drop table(:shared_attachments)
  end
end
