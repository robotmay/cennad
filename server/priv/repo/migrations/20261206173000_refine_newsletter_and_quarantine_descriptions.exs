defmodule Cennad.Repo.Migrations.RefineNewsletterAndQuarantineDescriptions do
  use Ecto.Migration

  @old_newsletters_desc "Opted-in publications, mailing lists, digests, release notes, and editorial updates meant for reading later."
  @new_newsletters_desc "Opted-in publications, mailing lists, brand and retail store newsletters, product announcements, seasonal/Black Friday sales, discounts, digests, release notes, auction/marketplace alerts, and editorial updates meant for reading later."

  @old_quarantine_desc "Spam, phishing, deceptive marketing, and unsolicited cold outreach (including unsolicited app developer, agency, SEO, or B2B sales pitches)."
  @new_quarantine_desc "Spam, phishing, credential scams, spoofed/unauthenticated senders, and unsolicited 1:1 cold B2B outreach (such as unsolicited app developer, agency, SEO, or lead-gen pitches without an unsubscribe header). NOT opted-in retail newsletters or brand promotions."

  def up do
    execute """
    UPDATE categories
    SET ai_description = '#{escape_sql(@new_newsletters_desc)}',
        updated_at = NOW()
    WHERE slug = 'newsletters'
      AND is_system = true
      AND ai_description = '#{escape_sql(@old_newsletters_desc)}'
    """

    execute """
    UPDATE categories
    SET ai_description = '#{escape_sql(@new_quarantine_desc)}',
        updated_at = NOW()
    WHERE slug = 'quarantine'
      AND is_system = true
      AND ai_description = '#{escape_sql(@old_quarantine_desc)}'
    """
  end

  def down do
    execute """
    UPDATE categories
    SET ai_description = '#{escape_sql(@old_newsletters_desc)}',
        updated_at = NOW()
    WHERE slug = 'newsletters'
      AND is_system = true
      AND ai_description = '#{escape_sql(@new_newsletters_desc)}'
    """

    execute """
    UPDATE categories
    SET ai_description = '#{escape_sql(@old_quarantine_desc)}',
        updated_at = NOW()
    WHERE slug = 'quarantine'
      AND is_system = true
      AND ai_description = '#{escape_sql(@new_quarantine_desc)}'
    """
  end

  defp escape_sql(str), do: String.replace(str, "'", "''")
end
