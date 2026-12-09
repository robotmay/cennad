defmodule Cennad.FileShares.SharedAttachment do
  @moduledoc """
  Ecto schema representing an S3-backed Mail Drop large attachment share.
  """
  use Ecto.Schema
  import Ecto.Changeset

  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id
  @timestamps_opts [type: :utc_datetime]

  @valid_modes ~w(single multipart)
  @valid_statuses ~w(uploading ready expired deleted)

  schema "shared_attachments" do
    field :token, :string
    field :object_key, :string
    field :filename, :string
    field :content_type, :string, default: "application/octet-stream"
    field :size_bytes, :integer
    field :upload_mode, :string, default: "single"
    field :upload_id, :string
    field :status, :string, default: "uploading"
    field :download_count, :integer, default: 0
    field :expires_at, :utc_datetime
    field :completed_at, :utc_datetime

    belongs_to :user, Cennad.Accounts.User

    timestamps()
  end

  def changeset(share, attrs) do
    share
    |> cast(attrs, [
      :id,
      :user_id,
      :token,
      :object_key,
      :filename,
      :content_type,
      :size_bytes,
      :upload_mode,
      :upload_id,
      :status,
      :download_count,
      :expires_at,
      :completed_at
    ])
    |> validate_required([
      :user_id,
      :token,
      :object_key,
      :filename,
      :content_type,
      :size_bytes,
      :upload_mode,
      :status,
      :expires_at
    ])
    |> validate_number(:size_bytes, greater_than: 0)
    |> validate_inclusion(:upload_mode, @valid_modes)
    |> validate_inclusion(:status, @valid_statuses)
    |> unique_constraint(:token)
  end
end
