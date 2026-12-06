defmodule CennadWeb.MailChannel do
  @moduledoc """
  Per-user real-time sync channel (`"user:<user_id>"`).
  Strictly rejects any attempt to join a topic not matching the verified socket `user_id`.
  """
  use CennadWeb, :channel

  @impl true
  def join("user:" <> requested_user_id, _payload, socket) do
    if requested_user_id == socket.assigns.user_id do
      if Application.get_env(:cennad, :start_runtime_on_boot, true) do
        Cennad.Runtime.ensure_all_user_accounts_started(requested_user_id)
      end

      {:ok, %{user_id: requested_user_id}, socket}
    else
      {:error, %{reason: "unauthorized_tenant"}}
    end
  end

  @impl true
  def handle_info({:imap_new_uids, event}, socket) do
    if event.user_id == socket.assigns.user_id do
      push(socket, "imap_new_uids", event)
    end

    {:noreply, socket}
  end

  def handle_info({:imap_idle_connected, event}, socket) do
    if event.user_id == socket.assigns.user_id do
      push(socket, "imap_idle_connected", event)
    end

    {:noreply, socket}
  end

  def handle_info({:mail_synced, payload}, socket) do
    if payload[:user_id] == socket.assigns.user_id do
      push(socket, "mail_synced", payload)
    end

    {:noreply, socket}
  end

  def handle_info({:account_status_changed, payload}, socket) do
    if payload[:user_id] == socket.assigns.user_id do
      push(socket, "account_status_changed", payload)
    end

    {:noreply, socket}
  end

  def handle_info({:sync_progress, payload}, socket) do
    if payload[:user_id] == socket.assigns.user_id do
      push(socket, "sync_progress", payload)
    end

    {:noreply, socket}
  end

  def handle_info({:preferences_updated, payload}, socket) do
    if payload[:user_id] == socket.assigns.user_id do
      push(socket, "preferences_updated", payload)
    end

    {:noreply, socket}
  end

  def handle_info({:drafts_updated, payload}, socket) do
    if payload[:user_id] == socket.assigns.user_id do
      push(socket, "drafts_updated", payload)
    end

    {:noreply, socket}
  end

  def handle_info({:categories_updated, payload}, socket) do
    if payload[:user_id] == socket.assigns.user_id do
      push(socket, "categories_updated", payload)
    end

    {:noreply, socket}
  end

  def handle_info({:accounts_updated, payload}, socket) do
    if payload[:user_id] == socket.assigns.user_id do
      push(socket, "accounts_updated", payload)
    end

    {:noreply, socket}
  end

  def handle_info({:playbook_updated, payload}, socket) do
    if payload[:user_id] == socket.assigns.user_id do
      push(socket, "playbook_updated", payload)
    end

    {:noreply, socket}
  end

  def handle_info({:rules_updated, payload}, socket) do
    if payload[:user_id] == socket.assigns.user_id do
      push(socket, "rules_updated", payload)
    end

    {:noreply, socket}
  end

  def handle_info({:sync_required, payload}, socket) do
    if payload[:user_id] == socket.assigns.user_id do
      push(socket, "sync_required", payload)
    end

    {:noreply, socket}
  end

  def handle_info(_other, socket), do: {:noreply, socket}
end
