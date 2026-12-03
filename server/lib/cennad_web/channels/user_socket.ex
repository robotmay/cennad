defmodule CennadWeb.UserSocket do
  use Phoenix.Socket

  alias Cennad.Accounts

  channel "user:*", CennadWeb.MailChannel

  @impl true
  def connect(%{"token" => token}, socket, _connect_info) when is_binary(token) do
    case Accounts.verify_api_token_session(token) do
      {:ok, user, token_id} ->
        {:ok, socket |> assign(:user_id, user.id) |> assign(:token_id, token_id)}

      :error ->
        :error
    end
  end

  def connect(_params, _socket, _connect_info), do: :error

  @impl true
  def id(socket), do: "user_socket:#{socket.assigns.token_id}"
end
