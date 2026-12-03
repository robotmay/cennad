defmodule Cennad.Repo.Migrations.AddPreviousMailboxToMessages do
  use Ecto.Migration

  def change do
    alter table(:messages) do
      add :previous_mailbox, :string
    end
  end
end
