defmodule Cennad.Mail.Category do
  use Ecto.Schema
  import Ecto.Changeset

  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id
  @timestamps_opts [type: :utc_datetime_usec]

  @notify_policies ~w(push silent_badge none)

  schema "categories" do
    field :slug, :string
    field :name, :string
    field :icon, :string, default: "tray"
    field :color, :string, default: "blue"
    field :ai_description, :string
    field :notify_policy, :string, default: "silent_badge"
    field :move_to_junk, :boolean, default: false
    field :is_system, :boolean, default: false
    field :sort_order, :integer, default: 100

    belongs_to :user, Cennad.Accounts.User

    timestamps()
  end

  def changeset(category, attrs) do
    category
    |> cast(attrs, [
      :user_id,
      :slug,
      :name,
      :icon,
      :color,
      :ai_description,
      :notify_policy,
      :move_to_junk,
      :is_system,
      :sort_order
    ])
    |> maybe_generate_slug()
    |> validate_required([:user_id, :slug, :name, :ai_description, :notify_policy])
    |> validate_format(:slug, ~r/^[a-z0-9][a-z0-9_-]{0,63}$/)
    |> validate_inclusion(:notify_policy, @notify_policies)
    |> unique_constraint([:user_id, :slug])
  end

  def default_definitions do
    [
      %{
        slug: "personal",
        name: "People",
        icon: "person.2",
        color: "blue",
        ai_description:
          "ONLY direct 1:1 emails written by a real individual human being (friends, family, colleagues, customers, active human replies). NEVER automated emails, company notifications, account/pension/billing alerts, newsletters, mailing lists, creator/platform updates, or no-reply senders — even when addressed to the user by name.",
        notify_policy: "push",
        move_to_junk: false,
        is_system: true,
        sort_order: 10
      },
      %{
        slug: "security",
        name: "Security",
        icon: "lock.shield",
        color: "indigo",
        ai_description:
          "One-time passcodes (OTP), two-factor authentication (2FA) codes, sign-in and new-device login notifications, magic sign-in links, password resets, and account security alerts.",
        notify_policy: "push",
        move_to_junk: false,
        is_system: true,
        sort_order: 15
      },
      %{
        slug: "transactional",
        name: "Transactional & Receipts",
        icon: "receipt",
        color: "amber",
        ai_description:
          "Automated order confirmations, payment receipts, invoices, payouts, shipping updates, booking confirmations, and non-security service notifications.",
        notify_policy: "silent_badge",
        move_to_junk: false,
        is_system: true,
        sort_order: 20
      },
      %{
        slug: "newsletters",
        name: "Newsletters",
        icon: "newspaper",
        color: "teal",
        ai_description:
          "Opted-in publications, mailing lists, brand and retail store newsletters, product announcements, seasonal/Black Friday sales, discounts, digests, release notes, auction/marketplace alerts, and editorial updates meant for reading later.",
        notify_policy: "none",
        move_to_junk: false,
        is_system: true,
        sort_order: 30
      },
      %{
        slug: "quarantine",
        name: "Quarantine & Junk",
        icon: "shield.slash",
        color: "red",
        ai_description:
          "Spam, phishing, credential scams, spoofed/unauthenticated senders, and unsolicited 1:1 cold B2B outreach (such as unsolicited app developer, agency, SEO, or lead-gen pitches without an unsubscribe header). NOT opted-in retail newsletters or brand promotions.",
        notify_policy: "none",
        move_to_junk: true,
        is_system: true,
        sort_order: 900
      }
    ]
  end

  defp maybe_generate_slug(changeset) do
    case {get_field(changeset, :slug), get_change(changeset, :name)} do
      {nil, name} when is_binary(name) ->
        slug =
          name
          |> String.downcase()
          |> String.replace(~r/[^a-z0-9]+/, "-")
          |> String.trim("-")
          |> String.slice(0, 64)

        put_change(changeset, :slug, slug)

      _ ->
        changeset
    end
  end
end
