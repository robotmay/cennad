defmodule Cennad.Repo.Migrations.WidenMessageHeaderColumns do
  use Ecto.Migration

  def change do
    alter table(:messages) do
      modify :message_id_header, :text, from: :string
      modify :thread_key, :text, from: :string
    end
  end
end
