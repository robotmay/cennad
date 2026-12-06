defmodule Cennad.Application do
  # See https://hexdocs.pm/elixir/Application.html
  # for more information on OTP Applications
  @moduledoc false

  use Application

  @impl true
  def start(_type, _args) do
    children = [
      CennadWeb.Telemetry,
      Cennad.Repo,
      {Oban, Application.fetch_env!(:cennad, Oban)},
      {DNSCluster, query: Application.get_env(:cennad, :dns_cluster_query) || :ignore},
      {Phoenix.PubSub, name: Cennad.PubSub},
      {Registry, keys: :unique, name: Cennad.Runtime.Registry},
      {DynamicSupervisor, name: Cennad.Runtime.UserDynamicSupervisor, strategy: :one_for_one},
      CennadWeb.Plugs.AuthRateLimiter.Store,
      CennadWeb.Endpoint
    ]

    # See https://hexdocs.pm/elixir/Supervisor.html
    # for other strategies and supported options
    opts = [strategy: :one_for_one, name: Cennad.Supervisor]

    with {:ok, sup_pid} <- Supervisor.start_link(children, opts) do
      if Application.get_env(:cennad, :start_runtime_on_boot, true) do
        Task.start(fn ->
          Process.sleep(250)
          Cennad.Runtime.boot_all_active_accounts()
        end)
      end

      {:ok, sup_pid}
    end
  end

  # Tell Phoenix to update the endpoint configuration
  # whenever the application is updated.
  @impl true
  def config_change(changed, _new, removed) do
    CennadWeb.Endpoint.config_change(changed, removed)
    :ok
  end
end
