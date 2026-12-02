defmodule Cennad.Runtime.AccountSupervisor do
  @moduledoc """
  Supervises the dedicated `ImapIdleWorker` and on-demand `ImapCommandWorker`
  for a single `MailAccount` inside its owning user's supervision tree.
  """
  use Supervisor

  alias Cennad.Runtime
  alias Cennad.Runtime.{ImapCommandWorker, ImapIdleWorker}

  def start_link(%{user_id: user_id, account_id: account_id} = config) do
    Supervisor.start_link(
      __MODULE__,
      config,
      name: Runtime.via({:account_sup, user_id, account_id})
    )
  end

  @impl true
  def init(config) do
    children = [
      {ImapIdleWorker, config},
      {ImapCommandWorker, config}
    ]

    Supervisor.init(children, strategy: :one_for_one)
  end
end
