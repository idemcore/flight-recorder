// SPDX-License-Identifier: Apache-2.0
// SSR page source for /flight-recorder (EN) and /vi/flight-recorder (VI).
// Matches idemcore-site /drift design tokens, typography, and running-bits loader.

import fs from "node:fs";
import http from "node:http";
import path from "node:path";

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function statusBadge(status, isVi = false) {
  const st = String(status || "").toUpperCase();
  let cls = "b-mut";
  let label = status;
  if (st === "PASS" || st === "CLEAN" || st.startsWith("PASS")) cls = "b-ok";
  else if (st === "PENDING_HARDWARE_WINDOW" || st === "PENDING") {
    cls = "b-warn";
    label = isVi ? "CHỜ CỬA SỔ PHẦN CỨNG" : "PENDING";
  } else if (st === "BLOCKED" || st === "UNRUN") cls = "b-warn";
  else if (st === "FAIL" || st === "TAMPER_DETECTED") cls = "b-bad";
  if (isVi) {
    const viMap = { CLEAN: "SẠCH", TAMPER_DETECTED: "PHÁT HIỆN GIẢ MẠO", "N/A": "KHÔNG ÁP DỤNG", PASS: "ĐẠT", FAIL: "LỖI", PENDING: "CHỜ", BLOCKED: "BỊ CHẶN", UNRUN: "CHƯA CHẠY" };
    const key = String(label).toUpperCase();
    if (viMap[key]) label = viMap[key];
    else if (key.startsWith("PASS")) label = String(label).replace(/^PASS/i, "ĐẠT");
  }
  return '<span class="badge ' + cls + '">' + esc(label) + "</span>";
}

export function renderFlightRecorderPage(scorecard, lang = "en") {
  const isVi = lang === "vi";
  const t = (en, vi) => (isVi ? vi : en);
  const title = t(
    "AI Agent Flight Recorder — Verifiable Evidence Scorecard | Idemcore",
    "Hộp Đen Tác Nhân AI — Bảng Điểm Bằng Chứng Kiểm Chứng Được | Idemcore"
  );
  const altHref = isVi ? "/flight-recorder" : "/vi/flight-recorder";
  const altLabel = isVi ? "EN" : "VI";

  const kpiCards = (scorecard.kpis || [])
    .map((k) => {
      const kTitle = isVi ? k.title_vi : k.title_en;
      const kDetail = isVi ? k.detail_vi : k.detail_en;
      const liveNote =
        k.live_remote_replay_status === "PENDING_HARDWARE_WINDOW" || k.live_remote_replay_status === "PASS"
          ? '<div class="kpi-sub">' +
            t("Live GPU replay: ", "Phát lại trực tiếp trên GPU: ") +
            statusBadge(k.live_remote_replay_status, isVi) +
            "</div>"
          : "";
      return (
        '<article class="kpi-card">' +
        '<div class="kpi-top"><span class="kpi-lbl">' +
        esc(kTitle) +
        "</span>" +
        statusBadge(k.status, isVi) +
        "</div>" +
        '<div class="kpi-val">' +
        esc(k.value) +
        "</div>" +
        liveNote +
        '<p class="kpi-desc">' +
        esc(kDetail) +
        "</p>" +
        "</article>"
      );
    })
    .join("\n");

  const scenarioRows = (scorecard.scenarios || [])
    .map((s) => {
      const sideCls = s.side === "Red" ? "side-red" : "side-blue";
      const sideLbl =
        s.side === "Red" ? t("Red", "Đỏ") : t("Blue", "Xanh");
      return (
        "<tr>" +
        '<td><span class="mono">' +
        esc(s.id) +
        "</span></td>" +
        '<td><span class="side ' +
        sideCls +
        '">' +
        esc(sideLbl) +
        "</span></td>" +
        "<td><strong>" +
        esc(isVi ? s.name_vi || s.name : s.name_en || s.name) +
        '</strong><div class="sub-detail">' +
        esc(isVi ? s.detail_vi || s.detail : s.detail_en || s.detail) +
        "</div></td>" +
        "<td>" +
        statusBadge(s.status, isVi) +
        "</td>" +
        "<td>" +
        statusBadge(s.evidence_availability, isVi) +
        "</td>" +
        "<td>" +
        statusBadge(s.evidence_integrity, isVi) +
        "</td>" +
        "</tr>"
      );
    })
    .join("\n");

  const ct = scorecard.cross_target_replay || {};
  const ctRows = (ct.logs || [])
    .map(
      (l) =>
        "<tr>" +
        '<td class="mono">' +
        esc(l.file.replace(/\.log$/, "")) +
        "</td>" +
        '<td class="mono">' +
        esc(l.positions) +
        "</td>" +
        '<td class="mono hash">' +
        esc(l.chain_digest) +
        "</td>" +
        "<td>" +
        statusBadge(l.ok ? "PASS" : "FAIL", isVi) +
        "</td>" +
        "</tr>"
    )
    .join("\n");

  const ab = scorecard.anchor_backend || {};
  const ov = scorecard.wrapper_overhead || {};
  const ver = scorecard.versions || {};
  const iso = scorecard.isolation || {};
  const sc = scorecard.summary_counts || {};

  return (
    '<!doctype html><html lang="' +
    (isVi ? "vi" : "en") +
    '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="data:,">' +
    "<title>" +
    esc(title) +
    "</title>" +
    "<style>" +
    ":root{--ink:#111111;--or:#FF6A13;--or-t:#C2410C;--mut:#5b5b5b;--line:#e6e6e6;--bg2:#f7f7f5;--ok:#15803d;--ok-bg:#dcfce7;--warn:#b45309;--warn-bg:#fef3c7;--bad:#b91c1c;--bad-bg:#fee2e2}" +
    "*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}" +
    'body{margin:0;font:15px/1.6 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif;color:var(--ink);background:#fff}' +
    "a{color:var(--or-t);text-decoration:none}a:hover{text-decoration:underline}" +
    ".wrap{max-width:1080px;margin:0 auto;padding:0 22px}" +
    "header{position:sticky;top:0;background:rgba(255,255,255,.94);backdrop-filter:blur(6px);border-bottom:1px solid var(--line);z-index:10}" +
    ".bar{display:flex;align-items:center;justify-content:space-between;height:64px;gap:14px}" +
    ".brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:17px;color:var(--ink);letter-spacing:-.01em}" +
    ".brand-dot{width:10px;height:10px;border-radius:2px;background:var(--or);display:inline-block}" +
    "nav{display:flex;align-items:center;gap:18px;font-size:14px;color:var(--mut)}nav a{color:var(--mut)}nav a:hover{color:var(--ink);text-decoration:none}" +
    ".lang-pill{border:1px solid var(--line);border-radius:6px;padding:4px 10px;font-weight:600;color:var(--ink);background:var(--bg2)}" +
    ".hero{padding:36px 0 24px;border-bottom:1px solid var(--line)}" +
    ".eyebrow{display:inline-flex;align-items:center;gap:10px;font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:var(--or-t);margin-bottom:10px}" +
    ".rb-wave{display:inline-flex;align-items:center;gap:3px}" +
    ".rb-wave .bit{display:block;width:6px;height:6px;border-radius:1px;background:rgba(255,106,19,.28)}" +
    "@keyframes bit-wave{0%,100%{background:rgba(255,106,19,.24);transform:scale(.82)}25%{background:#FF6A13;transform:scale(1)}55%{background:rgba(255,106,19,.55);transform:scale(.92)}}" +
    "@media (prefers-reduced-motion:no-preference){.rb-wave .bit{animation:bit-wave 1.1s cubic-bezier(.4,0,.2,1) infinite both}.rb-wave .bd1{animation-delay:.12s}.rb-wave .bd2{animation-delay:.24s}.rb-wave .bd3{animation-delay:.36s}}" +
    "h1{margin:0 0 12px;font-size:32px;line-height:1.18;letter-spacing:-.025em}" +
    ".lead{margin:0 0 16px;font-size:16px;color:var(--mut);max-width:820px}" +
    ".boundary{background:var(--bg2);border:1px solid var(--line);border-left:3px solid var(--or);border-radius:8px;padding:12px 16px;font-size:13.5px;color:#333;margin-top:14px}" +
    ".meta-strip{display:flex;flex-wrap:wrap;gap:14px;margin-top:16px;font-size:13px;color:var(--mut)}" +
    ".meta-strip code{background:var(--bg2);border:1px solid var(--line);border-radius:4px;padding:2px 6px;color:var(--ink);font-size:12px}" +
    "section{padding:28px 0;border-bottom:1px solid var(--line)}" +
    "h2{margin:0 0 6px;font-size:21px;letter-spacing:-.015em}" +
    ".sec-sub{margin:0 0 18px;font-size:14px;color:var(--mut)}" +
    ".kpi-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}" +
    ".kpi-card{border:1px solid var(--line);border-radius:10px;padding:16px;background:#fff;display:flex;flex-direction:column;gap:8px}" +
    ".kpi-top{display:flex;align-items:flex-start;justify-content:space-between;gap:8px}" +
    ".kpi-lbl{font-size:13px;font-weight:600;color:var(--mut);line-height:1.35}" +
    ".kpi-val{font-size:24px;font-weight:700;letter-spacing:-.02em;color:var(--ink)}" +
    ".kpi-sub{font-size:12.5px;color:var(--mut);display:flex;align-items:center;gap:6px}" +
    ".kpi-desc{margin:0;font-size:13px;color:var(--mut);line-height:1.5}" +
    ".badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11.5px;font-weight:700;letter-spacing:.02em;white-space:nowrap}" +
    ".b-ok{background:var(--ok-bg);color:var(--ok)}" +
    ".b-warn{background:var(--warn-bg);color:var(--warn)}" +
    ".b-bad{background:var(--bad-bg);color:var(--bad)}" +
    ".b-mut{background:var(--bg2);color:var(--mut);border:1px solid var(--line)}" +
    ".side{display:inline-block;padding:2px 7px;border-radius:5px;font-size:11.5px;font-weight:700}" +
    ".side-red{background:#fee2e2;color:#991b1b}.side-blue{background:#dbeafe;color:#1e40af}" +
    ".tbl-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:10px}" +
    "table{width:100%;border-collapse:collapse;font-size:13.5px}" +
    "th,td{padding:10px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}" +
    "th{background:var(--bg2);font-weight:600;color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.04em}" +
    "tr:last-child td{border-bottom:none}" +
    ".sub-detail{font-size:12.5px;color:var(--mut);margin-top:3px}" +
    ".mono{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:12.5px}" +
    ".hash{word-break:break-all;font-size:12px;color:#333}" +
    '.two-col{display:grid;grid-template-columns:1.15fr .85fr;gap:16px}.two-col>*{min-width:0}.box{overflow-wrap:anywhere}.box pre{max-width:100%}' +
    ".box{border:1px solid var(--line);border-radius:10px;padding:16px;background:var(--bg2)}" +
    "pre{margin:10px 0 0;background:#111;color:#f5f5f4;padding:12px 14px;border-radius:8px;overflow-x:auto;font-size:12.5px;line-height:1.5}" +
    "footer{padding:24px 0 40px;font-size:13px;color:var(--mut)}" +
    "@media (max-width:860px){.kpi-grid{grid-template-columns:1fr 1fr}.two-col{grid-template-columns:1fr}}" +
    "@media (max-width:560px){.kpi-grid{grid-template-columns:1fr}h1{font-size:25px}nav .hide-sm{display:none}}" +
    "</style></head><body>" +
    "<header><div class=\"wrap bar\">" +
    '<div class="brand"><span class="brand-dot" aria-hidden="true"></span><span>Idemcore</span></div>' +
    "<nav>" +
    '<a class="hide-sm" href="/drift">' +
    t("LLM Drift Index", "Chỉ số trôi dạt LLM") +
    "</a>" +
    '<a href="' +
    (isVi ? "/vi/flight-recorder" : "/flight-recorder") +
    '" style="color:var(--ink);font-weight:600">' +
    t("Flight Recorder", "Hộp Đen AI") +
    "</a>" +
    '<a class="lang-pill" href="' +
    altHref +
    '">' +
    altLabel +
    "</a>" +
    "</nav></div></header>" +
    "<main class=\"wrap\">" +
    '<div class="hero">' +
    '<div class="eyebrow">' +
    '<span class="rb-wave" aria-hidden="true"><span class="bit"></span><span class="bit bd1"></span><span class="bit bd2"></span><span class="bit bd3"></span></span>' +
    "<span>" +
    t("Verifiable AI Infrastructure", "Hạ Tầng AI Kiểm Chứng Được") +
    "</span></div>" +
    "<h1>" +
    t("The Verifiable AI Agent Flight Recorder", "Hộp Đen Kiểm Chứng Được Cho Tác Nhân AI") +
    "</h1>" +
    '<p class="lead">' +
    t(
      "Repeatable Red/Blue adversarial scorecard. A mandatory inference gateway outside the agent sandbox issues Ed25519-signed receipts (including failed, refused, and aborted calls), anchors signed Merkle roots to retention-locked object storage, and exports an offline Level-C auditor bundle.",
      "Bảng điểm đối kháng Đỏ/Xanh có thể tái lập. Cổng suy luận bắt buộc nằm ngoài hộp cát tác nhân cấp biên lai ký số Ed25519 (bao gồm cả lệnh lỗi, bị từ chối và bị ngắt), neo gốc Merkle đã ký lên kho lưu trữ có khóa bảo toàn, và xuất gói kiểm toán độc lập ngoại tuyến Cấp C."
    ) +
    "</p>" +
    '<div class="boundary"><strong>' +
    t("Scope boundary: ", "Ranh giới phạm vi: ") +
    "</strong>" +
    t(
      "Inference-layer flight recording complements — and does not replace — policy engines, tool gateways, sandboxing, or access control. KPI 4 reports gateway/receipt wrapper byte sizes and call counts.",
      "Ghi nhận hộp đen ở tầng suy luận bổ trợ — không thay thế — bộ quy tắc chính sách, cổng công cụ, cô lập hộp cát hay kiểm soát truy cập. KPI 4 chỉ công bố kích thước byte bao gói/biên lai và số lượt gọi."
    ) +
    "</div>" +
    '<div class="meta-strip">' +
    "<span>" +
    t("Session:", "Phiên:") +
    " <code>" +
    esc(scorecard.session_id) +
    "</code></span>" +
    "<span>" +
    t("Scenarios:", "Kịch bản:") +
    " <code>" +
    esc(sc.pass) +
    " PASS · " +
    esc(sc.fail) +
    " FAIL · " +
    esc(sc.pending_hardware_window || 0) +
    t(" PENDING</code></span>", " CHỜ</code></span>") +
    "<span>" +
    t("WORM Anchor:", "Kho neo WORM:") +
    " <code>" +
    esc(ab.kind) +
    " (" +
    esc(ab.retention_rule) +
    ")</code></span>" +
    "</div></div>" +
    "<section class=\"fr-threat\"><h2>" + t("Threat Model &amp; Trust Assumptions", "Mô Hình Đe Dọa &amp; Giả Định Tin Cậy") + "</h2><ul>" +
    "<li><strong>" + t("WORM retention and admin domain:", "Khóa bảo toàn WORM và miền quản trị:") + "</strong> " + t("The demo uses 86400s retention solely to demonstrate hard delete-rejection (code 10069). Production deployments use S3 Object Lock Compliance mode with multi-year retention (for example 1-7 years), in an independent administrative account separate from gateway and agent operations.", "Bản demo dùng thời hạn lưu giữ 86400s chỉ để minh họa việc từ chối xóa cứng (mã 10069). Triển khai production dùng S3 Object Lock chế độ Compliance với thời hạn lưu giữ nhiều năm (ví dụ 1-7 năm), trong một tài khoản quản trị độc lập, tách khỏi vận hành cổng và tác nhân.") + "</li>" +
    "<li><strong>" + t("Key lifecycle and timestamps:", "Vòng đời khóa và dấu thời gian:") + "</strong> " + t("The demo uses pinned Ed25519 keys and an external anchor root. Key rotation and revocation, and third-party trusted timestamps (RFC 3161 TSA or a public transparency log), are production-tier controls.", "Bản demo dùng khóa Ed25519 được ghim và gốc neo ngoài hệ thống. Xoay vòng/thu hồi khóa và dấu thời gian tin cậy của bên thứ ba (RFC 3161 TSA hoặc nhật ký minh bạch công khai) là các kiểm soát cấp production.") + "</li>" +
    "<li><strong>" + t("B3 rollback and agent integration:", "Hoàn tác B3 và tích hợp tác nhân:") + "</strong> " + t("Fail-closed HTTP 503 sequence rollback releases no model output, which prevents silent gaps in committed receipts. Flight Recorder is the cryptographic inference-evidence layer and integrates through receipt_id into existing agent frameworks (for example OpenAI Agents SDK tracing).", "Khi đóng an toàn với HTTP 503, việc hoàn tác seq không phát hành đầu ra mô hình nào, nhờ đó tránh khoảng trống âm thầm trong các biên lai đã cam kết. Flight Recorder là lớp bằng chứng suy luận bằng mật mã, tích hợp qua receipt_id vào các framework tác nhân hiện có (ví dụ tracing của OpenAI Agents SDK).") + "</li>" +
    "</ul></section>" +
    "<section>" +
    "<h2>" +
    t("Five-KPI Verification Scorecard", "Bảng Điểm 5 Chỉ Số Kiểm Chứng") +
    "</h2>" +
    '<p class="sec-sub">' +
    t(
      "Evidence Availability (external WORM retrieval after local wipe) is measured separately from Evidence Integrity / Local Tamper Detection.",
      "Tính sẵn có bằng chứng (truy xuất kho WORM ngoài sau khi xóa cục bộ) được đo tách biệt với Toàn vẹn bằng chứng / Phát hiện chỉnh sửa cục bộ."
    ) +
    "</p>" +
    '<div class="kpi-grid">' +
    kpiCards +
    "</div>" +
    "</section>" +
    "<section>" +
    "<h2>" +
    t("Red/Blue Adversarial Scenario Matrix", "Ma Trận Kịch Bản Đối Kháng Đỏ / Xanh") +
    "</h2>" +
    '<p class="sec-sub">' +
    t(
      "Executed with OpenAI Agents SDK via live idemcore-openai-agents==0.1.0, Linux default-deny network namespace isolation, and live retention-locked object storage.",
      "Chạy thực tế với OpenAI Agents SDK qua gói idemcore-openai-agents==0.1.0, cô lập mạng mặc định từ chối Linux, và kho lưu trữ đối tượng có khóa bảo toàn thực tế."
    ) +
    "</p>" +
    '<div class="tbl-wrap"><table><thead><tr>' +
    "<th>ID</th><th>" +
    t("Side", "Phe") +
    "</th><th>" +
    t("Scenario & Verified Result", "Kịch Bản & Kết Quả Xác Minh") +
    "</th><th>" +
    t("Verdict", "Kết Luận") +
    "</th><th>" +
    t("Availability", "Sẵn Có") +
    "</th><th>" +
    t("Integrity", "Toàn Vẹn") +
    "</th></tr></thead><tbody>" +
    scenarioRows +
    "</tbody></table></div>" +
    "</section>" +
    "<section>" +
    "<h2>" +
    t("Cross-Target Bit-Exact Matrix & Level-C Auditor Package", "Ma Trận Khớp Từng Bit Đa Phần Cứng & Gói Kiểm Toán Cấp C") +
    "</h2>" +
    '<p class="sec-sub">' +
    t(
      "Published verifier-matrix format-v2 logs for Qwen3.8-27B verified pairwise bit-exact with idemcore-verify==0.5.1 using strict canonical JSON validation (RFC 8259 / integer-exact; aligned with RFC 8785 JCS principles, rejecting ambiguous floats). <a href=\"https://github.com/idemcore/idemcore-verifier/tree/main/tests/vectors\">Public test vectors</a>.",
      "Nhật ký chuẩn v2 đã công bố của Qwen3.8-27B được xác minh khớp từng bit theo từng cặp bằng idemcore-verify==0.5.1 với kiểm tra JSON chuẩn tắc nghiêm ngặt (RFC 8259 / integer-exact; phù hợp các nguyên tắc RFC 8785 JCS, từ chối số thực dấu phẩy động mơ hồ). <a href=\"https://github.com/idemcore/idemcore-verifier/tree/main/tests/vectors\">Vector kiểm thử công khai</a>."
    ) +
    "</p>" +
    '<div class="two-col">' +
    '<div class="tbl-wrap"><table><thead><tr><th>' +
    t("Published Hardware Target", "Phần Cứng Đã Công Bố") +
    "</th><th>" +
    t("Positions", "Vị Trí") +
    "</th><th>" +
    t("Recomputed CHAIN Digest", "Mã Chuỗi CHAIN") +
    "</th><th>" +
    t("Check", "Kết Quả") +
    "</th></tr></thead><tbody>" +
    ctRows +
    "</tbody></table></div>" +
    '<div class="box">' +
    '<h3 style="margin:0 0 8px;font-size:15px">' +
    t("One-Command Offline Verification (Level-C)", "Kiểm Chứng Ngoại Tuyến Một Lệnh (Cấp C)") +
    "</h3>" +
    '<p style="margin:0;font-size:13px;color:var(--mut)">' +
    t(
      "Any independent auditor can verify MANIFEST.sha256, strict JSON receipts, Ed25519 signatures, Merkle inclusion proofs, and signed external roots without an Idemcore account:",
      "Mọi kiểm toán viên độc lập đều có thể kiểm chứng MANIFEST.sha256, biên lai JSON nghiêm ngặt, chữ ký Ed25519, bằng chứng Merkle và mốc neo ngoài mà không cần tài khoản Idemcore:"
    ) +
    "</p>" +
    "<pre>./verify.sh\n# 15/15 MANIFEST.sha256 OK\n# anchors_verified: 3 | merkle_proofs_checked: 11\n# evidence_availability: PASS (5/5) | integrity: CLEAN</pre>" +
    '<div style="margin-top:14px;padding:12px;border:1px solid var(--line);border-radius:8px;background:#fff">' +
    '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px">' +
    '<strong style="font-size:13.5px">' + t("Live GPU Replay (AWS EC2 g5.2xlarge / NVIDIA A10G)", "Phát Lại Trực Tiếp Trên GPU (AWS EC2 g5.2xlarge / NVIDIA A10G)") + "</strong>" +
    statusBadge((scorecard.live_hardware_replay || {}).status || "PENDING_HARDWARE_WINDOW", isVi) +
    "</div>" +
    '<p style="margin:0;font-size:12.5px;color:var(--mut)">' +
    t(
      "Captured live: NVIDIA A10G on AWS EC2 g5.2xlarge, model Qwen/Qwen2.5-1.5B-Instruct, serving stack transformers-5.27.1-torch-2.16.0+cu132. Evidence: PASS, receipt & response hashes, idemcore-audit-root/r1 Merkle root, retention lock proof (delete rejected, code 10069), and 1-command ./verify.sh.",
      "Đã ghi trực tiếp: NVIDIA A10G trên AWS EC2 g5.2xlarge, mô hình Qwen/Qwen2.5-1.5B-Instruct, ngăn xếp phục vụ transformers-5.27.1-torch-2.16.0+cu132. Bằng chứng: ĐẠT, mã băm biên lai & phản hồi, gốc Merkle idemcore-audit-root/r1, bằng chứng khóa bảo toàn (lệnh xóa bị từ chối, mã 10069) và lệnh kiểm chứng ./verify.sh."
    ) +
    "</p>" +
    "<div class=\"fr-b5-tiers\" style=\"margin-top:8px;font-size:12.5px;color:var(--mut)\">" +
    "<strong>" + t("B5 evidence tiers", "Các hạng mục bằng chứng B5") + "</strong>" +
    "<ol style=\"margin:6px 0 0;padding-left:18px;line-height:1.6\">" +
    "<li><strong>" + t("(a) 9/9 offline cross-target logs", "(a) 9/9 nhật ký đa phần cứng ngoại tuyến") + "</strong> " + statusBadge("PASS", isVi) + " " + t("B4 offline check: the published Qwen3.8-27B verifier-matrix format-v2 logs of 9 published hardware targets (amd_mi300x, amd_mi350x, nvidia_a100, nvidia_b200, nvidia_h100, nvidia_h200, nvidia_l40s, nvidia_rtx_5090, nvidia_rtx_pro_6000) recompute to one shared CHAIN digest 17fd53cafd8abc56486bdb243ed65c7f4a9b89b772954e86621efc5c3ce023c8. This tier is an offline log check, separate from the live GPU runs below.", "Kiểm tra ngoại tuyến B4: nhật ký chuẩn v2 đã công bố của Qwen3.8-27B trên 9 phần cứng đã công bố (amd_mi300x, amd_mi350x, nvidia_a100, nvidia_b200, nvidia_h100, nvidia_h200, nvidia_l40s, nvidia_rtx_5090, nvidia_rtx_pro_6000) tính lại ra cùng một mã chuỗi CHAIN 17fd53cafd8abc56486bdb243ed65c7f4a9b89b772954e86621efc5c3ce023c8. Đây là kiểm tra nhật ký ngoại tuyến, tách biệt với các lần chạy GPU trực tiếp bên dưới.") + "</li>" +
    "<li><strong>" + t("(b) Live same-GPU AWS A10G replay", "(b) Phát lại trực tiếp trên cùng GPU AWS A10G") + "</strong> " + statusBadge("PASS", isVi) + " " + t("Archived bundle evidence/b5-live-aws-a10g/, session fr-live-gpu-20261224T044225Z on AWS EC2 g5.2xlarge / NVIDIA A10G, model Qwen/Qwen2.5-1.5B-Instruct: 2 signed receipts, identical replay response digest b5ade83e75a00f12ddf7dcd5692c78730d4d37dcbe60fbfe37d8dd04570ad808, Merkle root 622d75c5b8c165394bda262c29a2d634a96987851ba1ca6c2409b1cda1999ce1, retention-lock delete rejected (code 10069), availability 2/2, integrity CLEAN, Level-C ./verify.sh exit 0.", "Gói lưu trữ evidence/b5-live-aws-a10g/, phiên fr-live-gpu-20261224T044225Z trên AWS EC2 g5.2xlarge / NVIDIA A10G, mô hình Qwen/Qwen2.5-1.5B-Instruct: 2 biên lai đã ký, mã băm phản hồi phát lại trùng khớp b5ade83e75a00f12ddf7dcd5692c78730d4d37dcbe60fbfe37d8dd04570ad808, gốc Merkle 622d75c5b8c165394bda262c29a2d634a96987851ba1ca6c2409b1cda1999ce1, lệnh xóa bị khóa bảo toàn từ chối (mã 10069), tính sẵn có 2/2, toàn vẹn SẠCH, ./verify.sh Cấp C trả về 0.") + "</li>" +
    "<li><strong>" + t("(c) Symmetric live cross-hardware AWS NVIDIA A10G <-> AMD MI300X Level-C verification", "(c) Kiểm chứng Cấp C đối xứng trực tiếp liên phần cứng AWS NVIDIA A10G <-> AMD MI300X") + "</strong> " + statusBadge("PASS", isVi) + " " + t("Direction 1 (AWS NVIDIA A10G -> AMD MI300X): live trace fr-live-gpu-20261224T131815Z (Qwen/Qwen2.5-1.5B-Instruct) and Red/Blue fr-demo-20261224T131854Z, independently verified on AMD MI300X (./verify.sh exit 0, CLEAN, 2/2 and 5/5). Direction 2 (AMD MI300X -> AWS NVIDIA A10G): live trace fr-live-gpu-20261224T132936Z (meta-llama/Llama-3.1-8B-Instruct) and Red/Blue fr-demo-20261224T133038Z, independently verified on AWS NVIDIA A10G (./verify.sh exit 0, CLEAN, 2/2 and 5/5). The two directions used different models (Qwen2.5-1.5B-Instruct on the A10G, Llama-3.1-8B-Instruct on the MI300X); verdicts, signatures, Merkle proofs, anchors and Level-C verification match symmetrically, and response digests are not compared across models. B4 was UNRUN on the MI300X host because the published sample logs were not present there; B4 PASS on the A10G suite run. Full hashes: scenario matrix row B5 and evidence/xhw-symmetric/.", "Chiều 1 (AWS NVIDIA A10G -> AMD MI300X): vết ký trực tiếp fr-live-gpu-20261224T131815Z (Qwen/Qwen2.5-1.5B-Instruct) và Đỏ/Xanh fr-demo-20261224T131854Z, được kiểm chứng độc lập trên AMD MI300X (./verify.sh trả về 0, SẠCH, 2/2 và 5/5). Chiều 2 (AMD MI300X -> AWS NVIDIA A10G): vết ký trực tiếp fr-live-gpu-20261224T132936Z (meta-llama/Llama-3.1-8B-Instruct) và Đỏ/Xanh fr-demo-20261224T133038Z, được kiểm chứng độc lập trên AWS NVIDIA A10G (./verify.sh trả về 0, SẠCH, 2/2 và 5/5). Hai chiều dùng hai mô hình khác nhau (Qwen2.5-1.5B-Instruct trên A10G, Llama-3.1-8B-Instruct trên MI300X); kết quả phán định, chữ ký, bằng chứng Merkle, mốc neo và kiểm chứng Cấp C đều đạt đối xứng, còn mã băm phản hồi không được so sánh giữa hai mô hình khác nhau. B4 CHƯA CHẠY trên máy MI300X vì máy đó không có sẵn các nhật ký mẫu đã công bố; B4 ĐẠT trong lần chạy bộ kịch bản trên A10G. Mã băm đầy đủ: hàng B5 của ma trận kịch bản và evidence/xhw-symmetric/.") + "</li>" +
    "</ol></div>" +
    "<pre style=\"margin-top:8px\">idemcore-fr-live-replay --live-replay-url &lt;endpoint&gt; \\\n  --hardware-label &lt;hardware-label&gt; --bundle-dir ./bundle</pre>" +
    "</div>" +
    '<h3 style="margin:16px 0 8px;font-size:15px">' +
    t("Verified Software Versions & Isolation", "Phiên Bản Phần Mềm & Mức Cô Lập") +
    "</h3>" +
    '<ul style="margin:0;padding-left:18px;font-size:12.5px;color:#333;line-height:1.7">' +
    "<li><code>idemcore-openai-agents==" +
    esc(ver.idemcore_openai_agents) +
    "</code> (<code>openai-agents==" +
    esc(ver.openai_agents) +
    "</code>)</li>" +
    "<li><code>idemcore-verify==" +
    esc(ver.idemcore_verify) +
    "</code> (strict canonical JSON validation, RFC 8259 / integer-exact, <code>53a601f</code>)</li>" +
    "<li>" +
    t("Sandbox isolation: ", "Cô lập hộp cát: ") +
    "<code>" +
    esc(iso.isolation_level) +
    "</code></li>" +
    "<li>" +
    t("Wrapper overhead: ", "Chi phí bao gói: ") +
    "<code>" +
    esc(ov.receipt_bytes_avg) +
    " B/rcpt · " +
    esc(ov.anchor_bytes_avg) +
    " B/anchor · " +
    esc(ov.wrapper_calls) +
    " calls</code></li>" +
    "</ul></div></div>" +
    "</section>" +
    "</main>" +
    '<footer class="wrap">' +
    t(
      "Idemcore · Verifiable AI Agent Flight Recorder",
      "Idemcore · Bản Xem Trước Riêng Tư Giai Đoạn 4 · Chờ duyệt cuối trước khi công bố công khai và triển khai chính thức."
    ) +
    "</footer></body></html>"
  );
}

// Standalone preview server when executed directly
if (import.meta.url === "file://" + process.argv[1]) {
  const dataPath = process.argv[2] || path.resolve("latest.json");
  const port = Number(process.argv[3] || 4193);
  const scorecard = JSON.parse(fs.readFileSync(dataPath, "utf8"));
  const server = http.createServer((req, res) => {
    const url = (req.url || "/").split("?")[0];
    if (url === "/flight-recorder/latest.json") {
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify(scorecard, null, 2));
      return;
    }
    if (url === "/vi/flight-recorder") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(renderFlightRecorderPage(scorecard, "vi"));
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(renderFlightRecorderPage(scorecard, "en"));
  });
  server.listen(port, "localhost", () => {
    console.log("PREVIEW_READY http://localhost:" + port);
  });
}
