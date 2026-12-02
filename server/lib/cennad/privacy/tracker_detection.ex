defmodule Cennad.Privacy.TrackerDetection do
  use Ecto.Schema
  import Ecto.Changeset

  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id
  @timestamps_opts [type: :utc_datetime_usec]

  @kinds ~w(open_pixel css_beacon click_wrapper tracking_param)

  schema "tracker_detections" do
    field :sender_domain, :string
    field :tracker_domain, :string
    field :vendor, :string
    field :kind, :string

    belongs_to :user, Cennad.Accounts.User
    belongs_to :message, Cennad.Mail.Message

    timestamps(updated_at: false)
  end

  def changeset(detection, attrs) do
    detection
    |> cast(attrs, [:user_id, :message_id, :sender_domain, :tracker_domain, :vendor, :kind])
    |> validate_required([:user_id, :message_id, :sender_domain, :tracker_domain, :vendor, :kind])
    |> update_change(:sender_domain, &String.downcase/1)
    |> update_change(:tracker_domain, &String.downcase/1)
    |> validate_inclusion(:kind, @kinds)
  end
end
