defmodule CennadWeb.DevRedirectController do
  use CennadWeb, :controller

  def index(conn, _params) do
    redirect(conn, to: "/dashboard")
  end
end
