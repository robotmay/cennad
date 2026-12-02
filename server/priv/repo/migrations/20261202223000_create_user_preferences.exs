defmodule Cennad.Repo.Migrations.CreateUserPreferences do
  use Ecto.Migration

  def up do
    create table(:user_preferences, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :user_id, references(:users, type: :binary_id, on_delete: :delete_all), null: false
      add :version, :bigint, null: false, default: 1
      add :encrypted_settings, :binary, null: false

      timestamps(type: :utc_datetime_usec)
    end

    create unique_index(:user_preferences, [:user_id])

    execute "GRANT SELECT, INSERT, UPDATE, DELETE ON user_preferences TO cennad_tenant"
    execute "ALTER TABLE user_preferences ENABLE ROW LEVEL SECURITY"
    execute "ALTER TABLE user_preferences FORCE ROW LEVEL SECURITY"

    execute """
    CREATE POLICY user_preferences_base_allow ON user_preferences
      FOR ALL
      TO PUBLIC
      USING (true)
      WITH CHECK (true)
    """

    execute """
    CREATE POLICY user_preferences_tenant_isolation ON user_preferences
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
    execute "DROP TABLE IF EXISTS user_preferences CASCADE"
  end
end
