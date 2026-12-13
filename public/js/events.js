/**
 * CYBERWATCH — Security Events Page Interactions
 * Handles modal inspection for security log payloads.
 */

document.addEventListener('DOMContentLoaded', () => {
  initEventModal();
});

function initEventModal() {
  const modal = document.getElementById('eventDetailsModal');
  const viewBtns = document.querySelectorAll('.btn-view-event');

  viewBtns.forEach(btn => {
    btn.addEventListener('click', async (e) => {
      e.preventDefault();
      const eventId = btn.getAttribute('data-event-id');
      if (!eventId) return;

      try {
        const res = await fetch(`/api/event/${eventId}`);
        const data = await res.json();

        if (data.success && data.event) {
          const ev = data.event;
          document.getElementById('modalEventId').textContent = `#${ev.id}`;
          document.getElementById('modalEventTimestamp').textContent = ev.timestamp;
          document.getElementById('modalEventUser').textContent = ev.username;
          document.getElementById('modalEventIp').textContent = ev.ip_address;
          document.getElementById('modalEventType').textContent = ev.event_type;
          document.getElementById('modalEventResult').textContent = ev.result;
          document.getElementById('modalEventDesc').textContent = ev.description;
          document.getElementById('modalEventRaw').textContent = ev.raw_data || 'N/A';

          const sevBadge = document.getElementById('modalEventSeverity');
          sevBadge.textContent = ev.severity;
          sevBadge.className = `badge badge-${ev.severity.toLowerCase()}`;

          modal.classList.add('show');
        }
      } catch (err) {
        console.error('Error fetching event details:', err);
      }
    });
  });

  // Close modal when clicking outside
  if (modal) {
    modal.addEventListener('click', (e) => {
      if (e.target === modal) {
        modal.classList.remove('show');
      }
    });
  }
}
