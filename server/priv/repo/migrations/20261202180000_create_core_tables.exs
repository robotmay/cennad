defmodule Cennad.Repo.Migrations.CreateCoreTables do
  use Ecto.Migration

  @tenant_tables [
    "mail_accounts",
    "categories",
    "messages",
    "tracker_detections",
    "blocking_rules",
    "trusted_contacts",
    "triage_examples",
    "triage_playbooks"
  ]

  def up do
    Oban.Migrations.up(version: 14)

    execute """
    DO $$
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cennad_tenant') THEN
        CREATE ROLE cennad_tenant NOLOGIN;
      END IF;
    END
    $$;
    """

    execute "GRANT cennad_tenant TO CURRENT_USER"
    execute "GRANT USAGE ON SCHEMA public TO cennad_tenant"

    create table(:users, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :email, :string, null: false
      add :password_hash, :string, null: false
      add :next_sync_seq, :bigint, null: false, default: 0

      timestamps(type: :utc_datetime_usec)
    end

    create unique_index(:users, ["lower(email)"], name: :users_lower_email_index)

    create table(:user_tokens, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :user_id, references(:users, type: :binary_id, on_delete: :delete_all), null: false
      add :token_hash, :binary, null: false
      add :context, :string, null: false
      add :device_name, :string
      add :encrypted_apns_token, :binary
      add :last_used_at, :utc_datetime_usec

      timestamps(type: :utc_datetime_usec, updated_at: false)
    end

    create unique_index(:user_tokens, [:context, :token_hash])
    create index(:user_tokens, [:user_id])

    create table(:mail_accounts, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :user_id, references(:users, type: :binary_id, on_delete: :delete_all), null: false
      add :label, :string, null: false
      add :email_address, :string, null: false
      add :imap_host, :string, null: false
      add :imap_port, :integer, null: false, default: 993
      add :smtp_host, :string, null: false
      add :smtp_port, :integer, null: false, default: 465
      add :encrypted_credentials, :binary, null: false
      add :status, :string, null: false, default: "active"
      add :last_error, :string
      add :inbox_uid_validity, :bigint
      add :inbox_last_uid, :bigint
      add :junk_mailbox, :string, null: false, default: "Junk"
      add :sent_mailbox, :string, null: false, default: "Sent"
      add :ai_config, :map, null: false, default: %{}

      timestamps(type: :utc_datetime_usec)
    end

    create index(:mail_accounts, [:user_id])

    create unique_index(:mail_accounts, [:user_id, "lower(email_address)"],
             name: :mail_accounts_user_email_index
           )

    create table(:categories, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :user_id, references(:users, type: :binary_id, on_delete: :delete_all), null: false
      add :slug, :string, null: false
      add :name, :string, null: false
      add :icon, :string, null: false, default: "tray"
      add :color, :string, null: false, default: "blue"
      add :ai_description, :text, null: false
      add :notify_policy, :string, null: false, default: "silent_badge"
      add :move_to_junk, :boolean, null: false, default: false
      add :is_system, :boolean, null: false, default: false
      add :sort_order, :integer, null: false, default: 100

      timestamps(type: :utc_datetime_usec)
    end

    create unique_index(:categories, [:user_id, :slug])

    create table(:messages, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :user_id, references(:users, type: :binary_id, on_delete: :delete_all), null: false

      add :account_id, references(:mail_accounts, type: :binary_id, on_delete: :delete_all),
        null: false

      add :category_id, references(:categories, type: :binary_id, on_delete: :nilify_all)
      add :mailbox, :string, null: false
      add :uid, :bigint, null: false
      add :uid_validity, :bigint, null: false
      add :message_id_header, :string
      add :thread_key, :string
      add :flags, {:array, :string}, null: false, default: []
      add :internal_date, :utc_datetime
      add :size_bytes, :integer
      add :has_attachments, :boolean, null: false, default: false
      add :encrypted_envelope, :binary, null: false
      add :priority, :string, null: false, default: "normal"
      add :spam_score, :float
      add :triage_status, :string, null: false, default: "pending"
      add :ai_model, :string
      add :ai_reasoning_encrypted, :binary
      add :provenance, :map, null: false, default: %{}
      add :tracker_count, :integer, null: false, default: 0
      add :unsubscribe_info, :map, null: false, default: %{}
      add :sync_seq, :bigint, null: false
      add :deleted_at, :utc_datetime_usec

      timestamps(type: :utc_datetime_usec)
    end

    create unique_index(:messages, [:user_id, :account_id, :mailbox, :uid_validity, :uid],
             name: :messages_unique_imap_uid_index
           )

    create index(:messages, [:user_id, :sync_seq])
    create index(:messages, [:user_id, :category_id, :internal_date])
    create index(:messages, [:user_id, :thread_key])

    create table(:tracker_detections, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :user_id, references(:users, type: :binary_id, on_delete: :delete_all), null: false

      add :message_id, references(:messages, type: :binary_id, on_delete: :delete_all),
        null: false

      add :sender_domain, :string, null: false
      add :tracker_domain, :string, null: false
      add :vendor, :string, null: false
      add :kind, :string, null: false

      timestamps(type: :utc_datetime_usec, updated_at: false)
    end

    create index(:tracker_detections, [:user_id, :vendor])
    create index(:tracker_detections, [:user_id, :sender_domain])
    create index(:tracker_detections, [:user_id, :message_id])

    create table(:blocking_rules, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :user_id, references(:users, type: :binary_id, on_delete: :delete_all), null: false
      add :rule_type, :string, null: false
      add :pattern, :string, null: false
      add :action, :string, null: false, default: "quarantine"

      timestamps(type: :utc_datetime_usec, updated_at: false)
    end

    create unique_index(:blocking_rules, [:user_id, :rule_type, "lower(pattern)"],
             name: :blocking_rules_unique_pattern_index
           )

    create table(:trusted_contacts, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :user_id, references(:users, type: :binary_id, on_delete: :delete_all), null: false
      add :email_hash, :binary, null: false
      add :encrypted_email, :binary, null: false
      add :source, :string, null: false, default: "sent"
      add :last_seen_at, :utc_datetime_usec

      timestamps(type: :utc_datetime_usec)
    end

    create unique_index(:trusted_contacts, [:user_id, :email_hash])

    create table(:triage_examples, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :user_id, references(:users, type: :binary_id, on_delete: :delete_all), null: false
      add :verdict, :string, null: false
      add :category_slug, :string
      add :encrypted_summary, :binary, null: false
      add :encrypted_embedding, :binary, null: false

      timestamps(type: :utc_datetime_usec, updated_at: false)
    end

    create index(:triage_examples, [:user_id, :verdict])

    create table(:triage_playbooks, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :user_id, references(:users, type: :binary_id, on_delete: :delete_all), null: false
      add :version, :integer, null: false
      add :encrypted_markdown, :binary, null: false
      add :overrides_since_distill, :integer, null: false, default: 0
      add :distilled_by_model, :string

      timestamps(type: :utc_datetime_usec)
    end

    create unique_index(:triage_playbooks, [:user_id, :version])

    execute "GRANT SELECT, UPDATE ON users TO cennad_tenant"
    execute "GRANT SELECT, INSERT, UPDATE, DELETE ON user_tokens TO cennad_tenant"

    for table <- @tenant_tables do
      execute "GRANT SELECT, INSERT, UPDATE, DELETE ON #{table} TO cennad_tenant"
      execute "ALTER TABLE #{table} ENABLE ROW LEVEL SECURITY"
      execute "ALTER TABLE #{table} FORCE ROW LEVEL SECURITY"

      execute """
      CREATE POLICY #{table}_base_allow ON #{table}
        FOR ALL
        TO PUBLIC
        USING (true)
        WITH CHECK (true)
      """

      execute """
      CREATE POLICY #{table}_tenant_isolation ON #{table}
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
  end

  def down do
    for table <- Enum.reverse(@tenant_tables) do
      execute "DROP TABLE IF EXISTS #{table} CASCADE"
    end

    drop_if_exists table(:user_tokens)
    drop_if_exists table(:users)
    Oban.Migrations.down(version: 1)
  end
end
