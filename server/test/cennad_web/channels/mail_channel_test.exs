defmodule CennadWeb.MailChannelTest do
  use Cennad.DataCase, async: true
  import Phoenix.ChannelTest

  alias Cennad.Accounts
  alias CennadWeb.{MailChannel, UserSocket}

  @endpoint CennadWeb.Endpoint

  test "authenticates API tokens and strictly prevents joining another user's channel" do
    {:ok, alice} =
      Accounts.register_user(%{email: "chan-alice@cennad.wales", password: "alice-password-123"})

    {:ok, bob} =
      Accounts.register_user(%{email: "chan-bob@cennad.wales", password: "bob-password-123"})

    {:ok, alice_token, _} = Accounts.issue_api_token(alice, device_name: "Alex's MacBook Pro")

    assert :error =
             connect(UserSocket, %{}, connect_info: %{x_headers: [{"x-cennad-token", "invalid-token"}]})

    assert :error = connect(UserSocket, %{"token" => alice_token})

    assert {:ok, socket} =
             connect(UserSocket, %{}, connect_info: %{x_headers: [{"x-cennad-token", alice_token}]})

    # Joining Bob's topic with Alice's authenticated socket must be rejected
    assert {:error, %{reason: "unauthorized_tenant"}} =
             subscribe_and_join(socket, MailChannel, "user:#{bob.id}")

    # Joining Alice's own topic succeeds and delivers only Alice's events
    assert {:ok, %{user_id: joined_id}, _channel_socket} =
             subscribe_and_join(socket, MailChannel, "user:#{alice.id}")

    assert joined_id == alice.id

    Phoenix.PubSub.broadcast(
      Cennad.PubSub,
      "user:#{alice.id}",
      {:imap_new_uids, %{user_id: alice.id, account_id: Ecto.UUID.generate(), uids: [55]}}
    )

    assert_push "imap_new_uids", %{uids: [55]}
  end
end
