defmodule Cennad.Release do
  @moduledoc """
  Production release tasks (`bin/cennad eval "Cennad.Release.migrate"`).
  """
  @app :cennad

  def migrate do
    load_app()

    for repo <- repos() do
      {:ok, _, _} = Ecto.Migrator.with_repo(repo, &Ecto.Migrator.run(&1, :up, all: true))
    end
  end

  def rollback(repo, version) do
    load_app()
    {:ok, _, _} = Ecto.Migrator.with_repo(repo, &Ecto.Migrator.run(&1, :down, to: version))
  end

  defp repos do
    Application.fetch_env!(@app, :ecto_repos)
  end

  defp load_app do
    _ = Application.ensure_all_started(:ssl)
    Application.load(@app)
  end
end
