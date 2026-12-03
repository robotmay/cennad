defmodule Cennad.Repo.Migrations.AddSecurityDefaultCategory do
  use Ecto.Migration

  def up do
    execute """
    INSERT INTO categories (
      id, user_id, slug, name, icon, color, ai_description,
      notify_policy, move_to_junk, is_system, sort_order, inserted_at, updated_at
    )
    SELECT
      gen_random_uuid(),
      u.id,
      'security',
      'Security',
      'lock.shield',
      'indigo',
      'One-time passcodes (OTP), two-factor authentication (2FA) codes, sign-in and new-device login notifications, magic sign-in links, password resets, and account security alerts.',
      'push',
      false,
      true,
      15,
      NOW(),
      NOW()
    FROM users u
    WHERE NOT EXISTS (
      SELECT 1 FROM categories c WHERE c.user_id = u.id AND c.slug = 'security'
    )
    """

    execute """
    UPDATE categories
    SET ai_description = 'Automated order confirmations, payment receipts, invoices, payouts, shipping updates, booking confirmations, and non-security service notifications.',
        updated_at = NOW()
    WHERE slug = 'transactional'
      AND is_system = true
      AND ai_description LIKE '%2FA/security codes%'
    """
  end

  def down do
    execute "DELETE FROM categories WHERE slug = 'security' AND is_system = true"
  end
end
