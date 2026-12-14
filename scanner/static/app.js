/* Dashboard behaviour. Kept in a file (no inline scripts) so a strict Content-Security-Policy works. */
(function () {
  "use strict";

  function $(selector, root) { return (root || document).querySelector(selector); }
  function $all(selector, root) { return Array.prototype.slice.call((root || document).querySelectorAll(selector)); }

  function formatBytes(bytes) {
    var units = ["B", "KB", "MB", "GB"];
    var value = bytes;
    var unit = 0;
    while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
    return value.toFixed(unit ? 1 : 0) + " " + units[unit];
  }

  async function readJson(response) {
    try { return await response.json(); } catch (e) { return {}; }
  }

  // Show times in the user's own time zone.
  $all("[data-time]").forEach(function (el) {
    var date = new Date(el.getAttribute("data-time"));
    if (!isNaN(date.getTime())) { el.textContent = date.toLocaleString(); }
  });

  // Bar chart widths (set from JavaScript because inline styles are blocked by the CSP).
  $all(".bar-fill").forEach(function (el) {
    var value = Number(el.dataset.value) || 0;
    var max = Number(el.dataset.max) || 1;
    el.style.width = (value ? Math.max(2, (100 * value) / max) : 0) + "%";
  });

  $all("form.js-busy-form").forEach(function (form) {
    form.addEventListener("submit", function () {
      var button = $("button[type=submit]", form);
      if (button) {
        setTimeout(function () { button.disabled = true; }, 0);
        button.textContent = button.dataset.busyText || "Working...";
      }
    });
  });

  $all("form.js-confirm").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.dataset.confirm || "Are you sure?")) { event.preventDefault(); }
    });
  });

  $all("form.js-autosubmit select").forEach(function (select) {
    select.addEventListener("change", function () { select.form.submit(); });
  });

  $all(".copyable").forEach(function (el) {
    el.addEventListener("click", function () {
      if (navigator.clipboard) {
        navigator.clipboard.writeText(el.textContent.trim()).then(function () {
          el.title = "Copied";
        });
      }
    });
  });

  // Mark a finding as false positive, or open again.
  $all(".js-fp").forEach(function (button) {
    button.addEventListener("click", async function () {
      var next = button.dataset.status === "false_positive" ? "open" : "false_positive";
      button.disabled = true;
      try {
        var response = await fetch("/api/findings/" + encodeURIComponent(button.dataset.id) + "/status", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status: next })
        });
        var data = await readJson(response);
        if (!response.ok) { throw new Error(data.error || response.statusText); }
        button.dataset.status = next;
        button.textContent = next === "false_positive" ? "Mark as open again" : "Mark as false positive";
        button.closest(".finding").classList.toggle("is-fp", next === "false_positive");
        var note = $("#fp-note");
        if (note) { note.hidden = false; }
      } catch (error) {
        window.alert("Could not update the finding: " + error.message);
      } finally {
        button.disabled = false;
      }
    });
  });

  // Live progress while a scan runs.
  var progress = $("[data-poll]");
  if (progress) {
    var url = progress.getAttribute("data-poll");
    var tick = async function () {
      try {
        var response = await fetch(url, { cache: "no-store" });
        var data = await readJson(response);
        if (response.ok && data.status !== "queued" && data.status !== "running") {
          window.location.reload();
          return;
        }
        updateTools(progress, data.tool_runs || {});
      } catch (error) {
        /* The server may be busy; try again on the next tick. */
      }
      window.setTimeout(tick, 2000);
    };
    window.setTimeout(tick, 1000);
  }

  function updateTools(root, runs) {
    var body = $("tbody", root);
    Object.keys(runs).forEach(function (name) {
      var run = runs[name];
      var row = $all("tr[data-tool]", body).filter(function (tr) { return tr.dataset.tool === name; })[0];
      if (!row) {
        var placeholder = $(".js-placeholder", body);
        if (placeholder) { placeholder.remove(); }
        row = document.createElement("tr");
        row.dataset.tool = name;
        var label = document.createElement("td");
        label.textContent = run.label + " ";
        var version = document.createElement("span");
        version.className = "muted small js-version";
        label.appendChild(version);
        var statusCell = document.createElement("td");
        var status = document.createElement("span");
        status.className = "status js-status";
        statusCell.appendChild(status);
        row.appendChild(label);
        row.appendChild(statusCell);
        ["num js-findings", "num js-seconds", "small js-message pre-line"].forEach(function (cls) {
          var cell = document.createElement("td");
          cell.className = cls;
          row.appendChild(cell);
        });
        body.appendChild(row);
      }
      $(".js-version", row).textContent = run.version || "";
      var badge = $(".js-status", row);
      badge.textContent = run.status;
      badge.className = "status js-status status-" + run.status;
      $(".js-findings", row).textContent = run.findings;
      $(".js-seconds", row).textContent = run.seconds + " s";
      $(".js-message", row).textContent = run.message || "";
    });
  }

  // Folder upload: the browser sends the files in batches so large projects work.
  var folderForm = $("#folder-form");
  if (folderForm) {
    var input = $("#folder-input");
    var summary = $("#folder-summary");
    var submit = $("#folder-submit");
    var progressBox = $("#folder-progress");
    var excluded = new Set(JSON.parse(folderForm.dataset.excluded || "[]"));
    var skipExtension = /\.(png|jpe?g|gif|bmp|ico|webp|tiff?|psd|svgz|mp[34]|m4a|mov|avi|mkv|wav|flac|ogg|zip|7z|rar|gz|tgz|bz2|xz|jar|war|ear|exe|dll|so|dylib|bin|iso|dmg|msi|pdf|docx?|xlsx?|pptx?|woff2?|ttf|otf|eot|class|pyc|o|obj|a|lib|db|sqlite)$/i;
    var maxFileBytes = 10 * 1024 * 1024;
    var selected = [];

    input.addEventListener("change", function () {
      var files = Array.prototype.slice.call(input.files || []);
      selected = files.filter(function (file) {
        var parts = (file.webkitRelativePath || file.name).split("/");
        var folders = parts.slice(0, -1);
        if (folders.some(function (part) { return excluded.has(part.toLowerCase()); })) { return false; }
        return file.size <= maxFileBytes && !skipExtension.test(file.name);
      });
      var total = selected.reduce(function (sum, file) { return sum + file.size; }, 0);
      var root = files.length ? (files[0].webkitRelativePath || "").split("/")[0] : "";
      folderForm.dataset.folder = root;
      summary.textContent = files.length
        ? root + ": " + selected.length.toLocaleString() + " files to upload (" + formatBytes(total) + "), " +
          (files.length - selected.length).toLocaleString() + " skipped (dependencies, binaries or files over 10 MB)."
        : "";
      submit.disabled = selected.length === 0;
    });

    var setProgress = function (fraction, text) {
      progressBox.hidden = false;
      $(".progress-fill", progressBox).style.width = Math.round(fraction * 100) + "%";
      $(".progress-text", progressBox).textContent = text;
    };

    folderForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      if (!selected.length) { return; }
      submit.disabled = true;
      input.disabled = true;
      setProgress(0, "Preparing upload...");
      try {
        var start = await fetch("/api/uploads", { method: "POST" });
        var started = await readJson(start);
        if (!start.ok) { throw new Error(started.error || "Could not start the upload."); }
        var uploadId = started.upload_id;
        var batch = [];
        var batchBytes = 0;
        var done = 0;
        var flush = async function () {
          if (!batch.length) { return; }
          var data = new FormData();
          batch.forEach(function (file) {
            data.append("paths", file.webkitRelativePath || file.name);
            data.append("files", file, file.name);
          });
          var response = await fetch("/api/uploads/" + uploadId + "/files", { method: "POST", body: data });
          var result = await readJson(response);
          if (!response.ok) { throw new Error(result.error || "Upload failed (" + response.status + ")."); }
          done += batch.length;
          batch = [];
          batchBytes = 0;
          setProgress(done / selected.length,
            "Uploaded " + done.toLocaleString() + " of " + selected.length.toLocaleString() + " files");
        };
        for (var i = 0; i < selected.length; i += 1) {
          batch.push(selected[i]);
          batchBytes += selected[i].size;
          if (batch.length >= 200 || batchBytes >= 32 * 1024 * 1024) { await flush(); }
        }
        await flush();
        setProgress(1, "Starting the scan...");
        var finish = new FormData();
        finish.append("name", folderForm.elements.name.value);
        finish.append("folder", folderForm.dataset.folder || "");
        var response = await fetch("/api/uploads/" + uploadId + "/finish", { method: "POST", body: finish });
        var result = await readJson(response);
        if (!response.ok) { throw new Error(result.error || "Could not start the scan."); }
        window.location.href = result.url;
      } catch (error) {
        window.alert(error.message);
        submit.disabled = false;
        input.disabled = false;
        progressBox.hidden = true;
      }
    });
  }
})();
