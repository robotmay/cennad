defmodule Cennad.TenantIsolationError do
  defexception [:message]
end

defmodule Cennad.Repo do
  @moduledoc """
  PostgreSQL repository enforcing mandatory `user_id` scoping on all tenant tables
  via `prepare_query/3` and supporting transactional PostgreSQL Row-Level Security (`with_tenant/2`).
  """
  use Ecto.Repo,
    otp_app: :cennad,
    adapter: Ecto.Adapters.Postgres

  import Ecto.Query

  @tenant_tables MapSet.new([
                   "mail_accounts",
                   "categories",
                   "messages",
                   "tracker_detections",
                   "blocking_rules",
                   "trusted_contacts",
                   "triage_examples",
                   "triage_playbooks",
                   "user_preferences",
                   "compose_drafts",
                   "device_contact_digests"
                 ])

  @tenant_process_key {__MODULE__, :current_tenant_user_id}

  @impl true
  def prepare_query(_operation, query, opts) do
    case source_table(query) do
      table when is_binary(table) ->
        if MapSet.member?(@tenant_tables, table) and
             not Keyword.get(opts, :skip_tenant_check, false) do
          user_id = Keyword.get(opts, :user_id) || Process.get(@tenant_process_key)

          case valid_uuid?(user_id) do
            true ->
              {where(query, [row], row.user_id == ^user_id), opts}

            false ->
              raise Cennad.TenantIsolationError,
                message:
                  "Query on tenant table #{inspect(table)} requires a valid :user_id option (or Repo.with_tenant/2)"
          end
        else
          {query, opts}
        end

      _ ->
        {query, opts}
    end
  end

  @impl true
  def default_options(_operation) do
    case Process.get(@tenant_process_key) do
      user_id when is_binary(user_id) -> [user_id: user_id]
      _ -> []
    end
  end

  @doc """
  Executes `fun` inside a database transaction locked to `user_id` at both the
  Ecto query layer and PostgreSQL Row-Level Security (`cennad_tenant` role + `app.current_user_id`).
  """
  @spec with_tenant(Ecto.UUID.t(), (-> result)) :: {:ok, result} | {:error, term()}
        when result: var
  def with_tenant(user_id, fun) when is_function(fun, 0) do
    unless valid_uuid?(user_id) do
      raise Cennad.TenantIsolationError,
        message: "Repo.with_tenant/2 requires a valid UUID user_id"
    end

    previous = Process.get(@tenant_process_key)

    transaction(fn ->
      Process.put(@tenant_process_key, user_id)

      try do
        query!("SELECT set_config('app.current_user_id', $1, true)", [user_id])
        query!("SET LOCAL ROLE cennad_tenant", [])
        fun.()
      after
        _ =
          try do
            query!("RESET ROLE", [])
          rescue
            _ -> :ok
          end

        _ =
          try do
            query!("SELECT set_config('app.current_user_id', $1, true)", [previous || ""])
          rescue
            _ -> :ok
          end

        if previous,
          do: Process.put(@tenant_process_key, previous),
          else: Process.delete(@tenant_process_key)
      end
    end)
  end

  defp source_table(%Ecto.Query{from: %Ecto.Query.FromExpr{source: {table, _schema}}})
       when is_binary(table),
       do: table

  defp source_table(_), do: nil

  defp valid_uuid?(value) when is_binary(value) do
    match?({:ok, _}, Ecto.UUID.cast(value))
  end

  defp valid_uuid?(_), do: false
end
