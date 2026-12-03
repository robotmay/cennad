defmodule Cennad.Repo.Migrations.CreateDeviceContactDigests do
  use Ecto.Migration

  def up do
    create table(:device_contact_digests, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :user_id, references(:users, type: :binary_id, on_delete: :delete_all), null: false
      add :email_digest, :binary, null: false

      timestamps(type: :utc_datetime_usec, updated_at: false)
    end

    create unique_index(:device_contact_digests, [:user_id, :email_digest])

    execute "GRANT SELECT, INSERT, UPDATE, DELETE ON device_contact_digests TO cennad_tenant"
    execute "ALTER TABLE device_contact_digests ENABLE ROW LEVEL SECURITY"
    execute "ALTER TABLE device_contact_digests FORCE ROW LEVEL SECURITY"

    execute """
    CREATE POLICY device_contact_digests_base_allow ON device_contact_digests
      FOR ALL
      TO PUBLIC
      USING (true)
      WITH CHECK (true)
    """

    execute """
    CREATE POLICY device_contact_digests_tenant_isolation ON device_contact_digests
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
    execute "DROP TABLE IF EXISTS device_contact_digests CASCADE"
  end
end
