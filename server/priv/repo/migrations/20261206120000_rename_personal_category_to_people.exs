defmodule Cennad.Repo.Migrations.RenamePersonalCategoryToPeople do
  use Ecto.Migration

  def up do
    execute """
    UPDATE categories
    SET name = 'People',
        ai_description = 'ONLY direct 1:1 emails written by a real individual human being (friends, family, colleagues, customers, active human replies). NEVER automated emails, company notifications, account/pension/billing alerts, newsletters, mailing lists, creator/platform updates, or no-reply senders — even when addressed to the user by name.',
        updated_at = NOW()
    WHERE slug = 'personal'
      AND is_system = true
    """
  end

  def down do
    execute """
    UPDATE categories
    SET name = 'Personal',
        ai_description = 'Direct, genuine correspondence from real people, colleagues, clients, or active threads requiring human attention.',
        updated_at = NOW()
    WHERE slug = 'personal'
      AND is_system = true
    """
  end
end
