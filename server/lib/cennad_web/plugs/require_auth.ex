defmodule CennadWeb.Plugs.RequireAuth do
  @moduledoc """
  Bearer API token authentication plug. Assigns `:current_user` and `:user_id`,
  rejecting unauthenticated requests with `401 Unauthorized`.
  """
  import Plug.Conn

  alias Cennad.Accounts

  def init(opts), do: opts

  def call(conn, _opts) do
    with ["Bearer " <> token] <- get_req_header(conn, "authorization"),
         {:ok, user, token_id} <- Accounts.verify_api_token_session(String.trim(token)) do
      conn
      |> assign(:current_user, user)
      |> assign(:user_id, user.id)
      |> assign(:token_id, token_id)
    else
      _ ->
        conn
        |> put_resp_content_type("application/json")
        |> send_resp(401, Jason.encode!(%{error: "unauthorized"}))
        |> halt()
    end
  end
end
