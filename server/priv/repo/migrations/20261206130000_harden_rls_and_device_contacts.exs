defmodule Cennad.Repo.Migrations.HardenRlsAndDeviceContacts do
  use Ecto.Migration

  def up do
    # 1. Enable & enforce PostgreSQL Row-Level Security on `user_tokens` and `users`
    execute "ALTER TABLE user_tokens ENABLE ROW LEVEL SECURITY"
    execute "ALTER TABLE user_tokens FORCE ROW LEVEL SECURITY"

    execute """
    CREATE POLICY user_tokens_base_allow ON user_tokens
      FOR ALL
      TO PUBLIC
      USING (true)
      WITH CHECK (true)
    """

    execute """
    CREATE POLICY user_tokens_tenant_isolation ON user_tokens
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

    execute "ALTER TABLE users ENABLE ROW LEVEL SECURITY"
    execute "ALTER TABLE users FORCE ROW LEVEL SECURITY"

    execute """
    CREATE POLICY users_base_allow ON users
      FOR ALL
      TO PUBLIC
      USING (true)
      WITH CHECK (true)
    """

    execute """
    CREATE POLICY users_tenant_isolation ON users
      AS RESTRICTIVE
      FOR ALL
      TO PUBLIC
      USING (
        current_user <> 'cennad_tenant'
        OR id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
      )
      WITH CHECK (
        current_user <> 'cennad_tenant'
        OR id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
      )
    """

    # 2. Partition `device_contact_digests` per device/token so multiple Apple devices never
    #    clobber each other's synced local Contacts digests.
    alter table(:device_contact_digests) do
      add :device_key, :string, null: false, default: "default"
    end

    drop_if_exists unique_index(:device_contact_digests, [:user_id, :email_digest])
    create unique_index(:device_contact_digests, [:user_id, :device_key, :email_digest])
  end

  def down do
    drop_if_exists unique_index(:device_contact_digests, [:user_id, :device_key, :email_digest])
    create unique_index(:device_contact_digests, [:user_id, :email_digest])

    alter table(:device_contact_digests) do
      remove :device_key
    end

    execute "DROP POLICY IF EXISTS users_tenant_isolation ON users"
    execute "DROP POLICY IF EXISTS users_base_allow ON users"
    execute "ALTER TABLE users NO FORCE ROW LEVEL SECURITY"
    execute "ALTER TABLE users DISABLE ROW LEVEL SECURITY"

    execute "DROP POLICY IF EXISTS user_tokens_tenant_isolation ON user_tokens"
    execute "DROP POLICY IF EXISTS user_tokens_base_allow ON user_tokens"
    execute "ALTER TABLE user_tokens NO FORCE ROW LEVEL SECURITY"
    execute "ALTER TABLE user_tokens DISABLE ROW LEVEL SECURITY"
  end
end
