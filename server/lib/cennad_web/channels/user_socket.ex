defmodule CennadWeb.UserSocket do
  use Phoenix.Socket

  alias Cennad.Accounts

  channel "user:*", CennadWeb.MailChannel

  @impl true
  def connect(_params, socket, connect_info) do
    with token when is_binary(token) <- header_token(connect_info),
         {:ok, user, token_id} <- Accounts.verify_api_token_session(token) do
      {:ok, socket |> assign(:user_id, user.id) |> assign(:token_id, token_id)}
    else
      _ -> :error
    end
  end

  defp header_token(%{x_headers: headers}) when is_list(headers) do
    Enum.find_value(headers, fn
      {k, v} when is_binary(k) and is_binary(v) ->
        if String.downcase(k) == "x-cennad-token" and String.trim(v) != "",
          do: String.trim(v),
          else: nil

      _ ->
        nil
    end)
  end

  defp header_token(_), do: nil

  @impl true
  def id(socket), do: "user_socket:#{socket.assigns.token_id}"
end
