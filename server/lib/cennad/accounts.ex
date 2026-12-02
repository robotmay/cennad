defmodule Cennad.Accounts do
  @moduledoc """
  User registration, authentication, API device token lifecycle, and per-user
  monotonic `sync_seq` allocation.
  """
  import Ecto.Query

  alias Cennad.Accounts.{User, UserToken}
  alias Cennad.Mail.Category
  alias Cennad.Repo

  @api_context "api"

  @spec register_user(map()) :: {:ok, User.t()} | {:error, Ecto.Changeset.t()}
  def register_user(attrs) when is_map(attrs) do
    Repo.transaction(fn ->
      case %User{} |> User.registration_changeset(attrs) |> Repo.insert() do
        {:ok, user} ->
          seed_default_categories!(user.id)
          user

        {:error, changeset} ->
          Repo.rollback(changeset)
      end
    end)
  end

  @spec get_user(Ecto.UUID.t()) :: User.t() | nil
  def get_user(id) when is_binary(id), do: Repo.get(User, id)

  @spec get_user_by_email(String.t()) :: User.t() | nil
  def get_user_by_email(email) when is_binary(email) do
    normalized = email |> String.trim() |> String.downcase()
    Repo.one(from u in User, where: fragment("lower(?)", u.email) == ^normalized)
  end

  @spec authenticate_user(String.t(), String.t()) ::
          {:ok, User.t()} | {:error, :invalid_credentials}
  def authenticate_user(email, password) when is_binary(email) and is_binary(password) do
    case get_user_by_email(email) do
      %User{password_hash: hash} = user ->
        if Bcrypt.verify_pass(password, hash) do
          {:ok, user}
        else
          {:error, :invalid_credentials}
        end

      nil ->
        Bcrypt.no_user_verify()
        {:error, :invalid_credentials}
    end
  end

  @spec issue_api_token(User.t(), keyword()) :: {:ok, String.t(), UserToken.t()}
  def issue_api_token(%User{id: user_id}, opts \\ []) do
    raw_bytes = :crypto.strong_rand_bytes(32)
    encoded_token = Base.url_encode64(raw_bytes, padding: false)
    token_hash = :crypto.hash(:sha256, raw_bytes)

    record =
      Repo.insert!(%UserToken{
        user_id: user_id,
        token_hash: token_hash,
        context: @api_context,
        device_name: Keyword.get(opts, :device_name),
        encrypted_apns_token: Keyword.get(opts, :apns_token),
        last_used_at: DateTime.utc_now()
      })

    {:ok, encoded_token, record}
  end

  @spec verify_api_token(String.t()) :: {:ok, User.t()} | :error
  def verify_api_token(encoded_token) when is_binary(encoded_token) do
    with {:ok, raw_bytes} <- Base.url_decode64(encoded_token, padding: false) do
      token_hash = :crypto.hash(:sha256, raw_bytes)

      query =
        from t in UserToken,
          join: u in assoc(t, :user),
          where: t.context == ^@api_context and t.token_hash == ^token_hash,
          select: u

      case Repo.one(query) do
        %User{} = user -> {:ok, user}
        nil -> :error
      end
    else
      _ -> :error
    end
  end

  @doc """
  Atomically increments and returns the user's next monotonic sync sequence number.
  """
  @spec next_sync_seq!(Ecto.UUID.t()) :: pos_integer()
  def next_sync_seq!(user_id) when is_binary(user_id) do
    {:ok, bin_uuid} = Ecto.UUID.dump(user_id)

    %{rows: [[seq]]} =
      Repo.query!(
        "UPDATE users SET next_sync_seq = next_sync_seq + 1, updated_at = NOW() WHERE id = $1 RETURNING next_sync_seq",
        [bin_uuid]
      )

    seq
  end

  defp seed_default_categories!(user_id) do
    for attrs <- Category.default_definitions() do
      %Category{}
      |> Category.changeset(Map.put(attrs, :user_id, user_id))
      |> Repo.insert!(user_id: user_id)
    end
  end
end
