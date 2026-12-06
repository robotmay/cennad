defmodule Cennad.IMAP.Transport do
  @moduledoc """
  Socket transport behaviour for IMAP connections.
  Uses verified implicit TLS (`Cennad.IMAP.Transport.SSL`) in production and
  supports local loopback TCP (`Cennad.IMAP.Transport.TCP`) in deterministic ExUnit tests.
  """

  @type socket :: term()

  @callback connect(String.t(), :inet.port_number(), keyword()) ::
              {:ok, socket()} | {:error, term()}
  @callback send(socket(), iodata()) :: :ok | {:error, term()}
  @callback recv(socket(), non_neg_integer(), timeout()) ::
              {:ok, binary()} | {:error, term()}
  @callback setopts(socket(), list()) :: :ok | {:error, term()}
  @callback close(socket()) :: :ok

  defmodule SSL do
    @behaviour Cennad.IMAP.Transport

    @impl true
    def connect(host, port, opts \\ []) when is_binary(host) and is_integer(port) do
      timeout = Keyword.get(opts, :timeout, 15_000)
      verify_peer = Keyword.get(opts, :verify_peer, true)
      pinned_ip = Keyword.get(opts, :pinned_ip)

      tls_opts =
        if verify_peer do
          [
            verify: :verify_peer,
            cacerts: :public_key.cacerts_get(),
            depth: 4,
            server_name_indication: String.to_charlist(host),
            customize_hostname_check: [
              match_fun: :public_key.pkix_verify_hostname_match_fun(:https)
            ]
          ]
        else
          [verify: :verify_none]
        end

      dial_target =
        case pinned_ip do
          ip when is_tuple(ip) -> ip
          _ -> String.to_charlist(host)
        end

      inet_family_opt =
        if is_tuple(pinned_ip) and tuple_size(pinned_ip) == 8, do: [:inet6], else: []

      socket_opts = inet_family_opt ++ [:binary, active: false, packet: :raw] ++ tls_opts
      :ssl.connect(dial_target, port, socket_opts, timeout)
    end

    @impl true
    def send(socket, data), do: :ssl.send(socket, data)

    @impl true
    def recv(socket, length, timeout), do: :ssl.recv(socket, length, timeout)

    @impl true
    def setopts(socket, opts), do: :ssl.setopts(socket, opts)

    @impl true
    def close(socket) do
      _ = :ssl.close(socket)
      :ok
    end
  end

  defmodule TCP do
    @moduledoc """
    Loopback TCP transport for local ExUnit IMAP protocol tests.
    """
    @behaviour Cennad.IMAP.Transport

    @impl true
    def connect(host, port, opts \\ []) when is_binary(host) and is_integer(port) do
      timeout = Keyword.get(opts, :timeout, 5_000)

      :gen_tcp.connect(
        String.to_charlist(host),
        port,
        [:binary, active: false, packet: :raw],
        timeout
      )
    end

    @impl true
    def send(socket, data), do: :gen_tcp.send(socket, data)

    @impl true
    def recv(socket, length, timeout), do: :gen_tcp.recv(socket, length, timeout)

    @impl true
    def setopts(socket, opts), do: :inet.setopts(socket, opts)

    @impl true
    def close(socket), do: :gen_tcp.close(socket)
  end
end
