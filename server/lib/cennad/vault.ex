defmodule Cennad.Vault do
  @moduledoc """
  Versioned AES-256-GCM authenticated encryption and HMAC blind indexing
  for protecting credentials, envelopes, push tokens, and triage embeddings at rest.
  """

  @version 1
  @version_aad 2
  @aad "cennad.vault.v1"

  @spec encrypt(binary(), binary()) :: {:ok, binary()} | :error
  def encrypt(plaintext, aad \\ @aad) when is_binary(plaintext) and is_binary(aad) do
    iv = :crypto.strong_rand_bytes(12)
    ver = if aad == @aad, do: @version, else: @version_aad

    {ciphertext, tag} =
      :crypto.crypto_one_time_aead(
        :aes_256_gcm,
        derive_key(:encryption),
        iv,
        plaintext,
        aad,
        true
      )

    {:ok, <<ver::8, iv::binary-size(12), tag::binary-size(16), ciphertext::binary>>}
  rescue
    _ -> :error
  end

  @spec decrypt(binary(), binary()) :: {:ok, binary()} | :error
  def decrypt(ciphertext, aad \\ @aad)

  def decrypt(<<@version::8, iv::binary-size(12), tag::binary-size(16), ciphertext::binary>>, _aad) do
    case :crypto.crypto_one_time_aead(
           :aes_256_gcm,
           derive_key(:encryption),
           iv,
           ciphertext,
           @aad,
           tag,
           false
         ) do
      plaintext when is_binary(plaintext) -> {:ok, plaintext}
      :error -> :error
    end
  end

  def decrypt(
        <<@version_aad::8, iv::binary-size(12), tag::binary-size(16), ciphertext::binary>>,
        aad
      )
      when is_binary(aad) do
    case :crypto.crypto_one_time_aead(
           :aes_256_gcm,
           derive_key(:encryption),
           iv,
           ciphertext,
           aad,
           tag,
           false
         ) do
      plaintext when is_binary(plaintext) -> {:ok, plaintext}
      :error -> :error
    end
  end

  def decrypt(_, _aad), do: :error

  @doc """
  Computes a deterministic, domain-separated HMAC-SHA256 blind index.
  """
  @spec blind_index(String.t(), String.t()) :: binary()
  def blind_index(domain, value) when is_binary(domain) and is_binary(value) do
    normalized = value |> String.trim() |> String.downcase()
    :crypto.mac(:hmac, :sha256, derive_key({:blind_index, domain}), normalized)
  end

  @doc """
  Computes a strictly tenant-scoped deterministic HMAC-SHA256 blind index bound to
  `{user_id, domain}` so identical contacts across different users produce distinct digests.
  """
  @spec tenant_blind_index(String.t(), String.t(), String.t()) :: binary()
  def tenant_blind_index(user_id, domain, value)
      when is_binary(user_id) and is_binary(domain) and is_binary(value) do
    normalized = value |> String.trim() |> String.downcase()
    :crypto.mac(:hmac, :sha256, derive_key({:blind_index, "#{domain}:#{user_id}"}), normalized)
  end

  @doc """
  Derives a per-user 256-bit HMAC key so iOS/macOS clients can compute one-way blind digests
  of Apple Contacts email addresses locally without uploading plaintext contact information.
  """
  @spec device_contact_hmac_key(String.t()) :: binary()
  def device_contact_hmac_key(user_id) when is_binary(user_id) do
    blind_index("device_contact_hmac_key_v1", user_id)
  end

  @doc """
  Computes the per-user 32-byte HMAC-SHA256 digest for a normalized email address, matching
  `CryptoKit.HMAC<SHA256>` on iOS and macOS.
  """
  @spec device_contact_digest(String.t(), String.t()) :: binary()
  def device_contact_digest(user_id, email) when is_binary(user_id) and is_binary(email) do
    normalized = email |> String.trim() |> String.downcase()
    :crypto.mac(:hmac, :sha256, device_contact_hmac_key(user_id), normalized)
  end

  defp derive_key(:encryption) do
    case Application.get_env(:cennad, :vault_key) do
      key when is_binary(key) and byte_size(key) == 32 ->
        key

      key when is_binary(key) and byte_size(key) > 0 ->
        :crypto.hash(:sha256, "cennad-vault-enc-v1:" <> key)

      _ ->
        :crypto.hash(:sha256, "cennad-vault-enc-v1:" <> secret_key_base!())
    end
  end

  defp derive_key({:blind_index, domain}) do
    base =
      case Application.get_env(:cennad, :blind_index_key) do
        key when is_binary(key) and byte_size(key) > 0 -> key
        _ -> secret_key_base!()
      end

    :crypto.hash(:sha256, "cennad-blind-index-v1:#{domain}:" <> base)
  end

  defp secret_key_base! do
    endpoint_skb =
      try do
        CennadWeb.Endpoint.config(:secret_key_base)
      rescue
        ArgumentError -> nil
      end

    endpoint_skb ||
      Application.get_env(:cennad, CennadWeb.Endpoint)[:secret_key_base] ||
      raise "Cennad.Vault requires :vault_key or Endpoint :secret_key_base to be configured"
  end

  defmodule Binary do
    @moduledoc """
    Ecto.Type encrypting UTF-8 strings or raw binaries with `Cennad.Vault`.
    """
    use Ecto.Type

    @impl true
    def type, do: :binary

    @impl true
    def cast(nil), do: {:ok, nil}
    def cast(value) when is_binary(value), do: {:ok, value}
    def cast(_), do: :error

    @impl true
    def dump(nil), do: {:ok, nil}
    def dump(value) when is_binary(value), do: Cennad.Vault.encrypt(value)
    def dump(_), do: :error

    @impl true
    def load(nil), do: {:ok, nil}
    def load(value) when is_binary(value), do: Cennad.Vault.decrypt(value)
    def load(_), do: :error

    @impl true
    def equal?(a, b), do: a == b
  end

  defmodule Map do
    @moduledoc """
    Ecto.Type JSON-encoding and AES-256-GCM encrypting map structures at rest.
    """
    use Ecto.Type

    @impl true
    def type, do: :binary

    @impl true
    def cast(nil), do: {:ok, nil}
    def cast(value) when is_map(value), do: {:ok, stringify_keys(value)}
    def cast(_), do: :error

    @impl true
    def dump(nil), do: {:ok, nil}

    def dump(value) when is_map(value) do
      with {:ok, json} <- Jason.encode(value) do
        Cennad.Vault.encrypt(json)
      else
        _ -> :error
      end
    end

    def dump(_), do: :error

    @impl true
    def load(nil), do: {:ok, nil}

    def load(value) when is_binary(value) do
      with {:ok, json} <- Cennad.Vault.decrypt(value),
           {:ok, decoded} when is_map(decoded) <- Jason.decode(json) do
        {:ok, decoded}
      else
        _ -> :error
      end
    end

    def load(_), do: :error

    @impl true
    def equal?(a, b), do: a == b

    defp stringify_keys(map) do
      Enum.into(map, %{}, fn
        {k, v} when is_atom(k) -> {Atom.to_string(k), normalize_val(v)}
        {k, v} -> {k, normalize_val(v)}
      end)
    end

    defp normalize_val(v) when is_map(v), do: stringify_keys(v)
    defp normalize_val(v) when is_list(v), do: Enum.map(v, &normalize_val/1)
    defp normalize_val(v), do: v
  end

  defmodule Vector do
    @moduledoc """
    Ecto.Type packing float32 embedding vectors and encrypting them with AES-256-GCM.
    Includes fast exact cosine similarity for per-user few-shot retrieval.
    """
    use Ecto.Type

    @impl true
    def type, do: :binary

    @impl true
    def cast(nil), do: {:ok, nil}

    def cast(values) when is_list(values) do
      if Enum.all?(values, &is_number/1) do
        {:ok, Enum.map(values, &(&1 * 1.0))}
      else
        :error
      end
    end

    def cast(_), do: :error

    @impl true
    def dump(nil), do: {:ok, nil}

    def dump(values) when is_list(values) do
      packed =
        for v <- values, into: <<>> do
          <<v::float-32-little>>
        end

      Cennad.Vault.encrypt(packed)
    end

    def dump(_), do: :error

    @impl true
    def load(nil), do: {:ok, nil}

    def load(ciphertext) when is_binary(ciphertext) do
      case Cennad.Vault.decrypt(ciphertext) do
        {:ok, packed} when rem(byte_size(packed), 4) == 0 ->
          {:ok, for(<<v::float-32-little <- packed>>, do: v)}

        _ ->
          :error
      end
    end

    def load(_), do: :error

    @spec cosine_similarity([float()], [float()]) :: float()
    def cosine_similarity(vec_a, vec_b)
        when is_list(vec_a) and is_list(vec_b) and length(vec_a) == length(vec_b) and vec_a != [] do
      {dot, norm_a, norm_b} =
        Enum.zip_reduce(vec_a, vec_b, {0.0, 0.0, 0.0}, fn a, b, {d, na, nb} ->
          {d + a * b, na + a * a, nb + b * b}
        end)

      denom = :math.sqrt(norm_a) * :math.sqrt(norm_b)
      if denom == 0.0, do: 0.0, else: dot / denom
    end

    def cosine_similarity(_, _), do: 0.0
  end
end
