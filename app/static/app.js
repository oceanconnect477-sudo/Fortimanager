async function loadDevices() {
  const res = await fetch('/api/devices');
  const data = await res.json();
  document.getElementById('deviceList').textContent = JSON.stringify(data, null, 2);
}

async function loadTemplates() {
  const res = await fetch('/api/templates');
  const data = await res.json();
  document.getElementById('templateList').textContent = JSON.stringify(data, null, 2);
}

async function importCsv() {
  const fileInput = document.getElementById('csvFile');
  if (!fileInput.files.length) return;
  const formData = new FormData();
  formData.append('file', fileInput.files[0]);
  const res = await fetch('/api/devices/import', { method: 'POST', body: formData });
  const data = await res.json();
  document.getElementById('deviceList').textContent = JSON.stringify(data, null, 2);
}

async function runPlan() {
  const templateId = document.getElementById('templateId').value;
  const res = await fetch('/api/plan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ template_id: parseInt(templateId, 10) })
  });
  const data = await res.json();
  document.getElementById('planResult').textContent = JSON.stringify(data, null, 2);
}

async function runDeployment() {
  const templateId = document.getElementById('templateId').value;
  const res = await fetch('/api/run', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ template_id: parseInt(templateId, 10) })
  });
  const data = await res.json();
  document.getElementById('runResult').textContent = JSON.stringify(data, null, 2);
}

loadDevices();
loadTemplates();
