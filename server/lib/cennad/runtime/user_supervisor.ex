defmodule Cennad.Runtime.UserSupervisor do
  @moduledoc """
  Per-user supervisor isolating a user's in-memory `Task.Supervisor` (for MIME + AI triage)
  and `DynamicSupervisor` of per-account IMAP supervision trees.
  """
  use Supervisor

  alias Cennad.Runtime

  def start_link(user_id) when is_binary(user_id) do
    Supervisor.start_link(__MODULE__, user_id, name: Runtime.via({:user_sup, user_id}))
  end

  @impl true
  def init(user_id) do
    children = [
      {Task.Supervisor, name: Runtime.via({:user_tasks, user_id})},
      {DynamicSupervisor, name: Runtime.via({:account_dyn_sup, user_id}), strategy: :one_for_one}
    ]

    Supervisor.init(children, strategy: :one_for_one)
  end
end
