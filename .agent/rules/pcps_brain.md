# PCPS Master Brain & Autonomous Execution Engine
# Project: PUNCH CARD PRINTING SYSTEM (PCPS) — HAL Accessories Division, Lucknow
# Stack: ASP.NET 4.8 (C#) | Oracle Database 11g R2 (Managed ODAC) | Vanilla JS & HTML5 Canvas | CSS @page (300 DPI)

---

## 1. AGENT AUTOMATION PROTOCOL (Self-Executing Loop)

Whenever the user says **"Next task"**, **"T001 shuru karo"**, or asks to build/fix any feature, execute this exact loop autonomously without asking unnecessary questions:

1. **Identify the Active Task:** Match against `TASK_MEMORY_STATE (TMS)` below.
2. **Consult Domain Rules:** Check Section 4 for card dimensions, category colors, and division logic before touching code.
3. **Climb the Ponytail Ladder (Zero Bloat):**
   - Write the shortest, cleanest working diff.
   - Use native .NET 4.8 and direct ODAC methods — **NO unnecessary abstractions**.
4. **Apply LAN Security:** Apply parameterization, magic-byte checks, and audit logging (Section 3).
5. **Verify:** Perform a direct self-check or unit assertion.
6. **Update State:** Mark the task `[DONE]` in TMS, update progress percentage, and brief the human in **3 concise bullet points** (Hinglish/English).

---

## 2. CODE REDUCTION RULES (Unnecessary Code & Length Prevention)

* **No Over-Abstraction (Direct ODAC over Wrappers):**
  - Do NOT create `IRepository<T>`, `GenericUnitOfWork`, or DTO-mapping libraries (like AutoMapper).
  - Use direct, clean `OracleConnection` and `OracleCommand` wrapped in `using (...)` blocks.
* **No Unrequested Dependencies / Frameworks:**
  - Frontend is strictly **Vanilla JS + HTML5 Canvas + CSS**. No React, Vue, Tailwind, or NPM build pipelines.
  - Backend is strictly **ASP.NET 4.8 WebForms / Web API 2 / Generic Handlers (.ashx)**.
* **Single-File Cohesion:**
  - Keep related UI markup (`.aspx`) and code-behind (`.aspx.cs`) focused. Avoid splitting simple logic into 4 separate helper files.
* **Native .NET 4.8 First:**
  - If `System.IO.File`, `System.Drawing`, or `System.Data` can do it in 2 lines, use it directly.

---

## 3. PRAGMATIC LAN SECURITY (Zero-Bloat Internal Protection)

Because PCPS runs on an isolated corporate LAN, avoid heavy internet-grade security bloat (no JWT, OAuth2, or IdentityServer). Enforce these lightweight, native guards:

1. **SQL Injection Guard (Mandatory 100%):**
   - NEVER use string concatenation (`$"SELECT ... WHERE id = '{val}'"`).
   - ALWAYS use `OracleParameter` with explicit `OracleDbType`:
     ```csharp
     using (var cmd = new OracleCommand("SELECT ... FROM TELDIR_EMP_INFO WHERE PBNO = :p_pbno", conn)) {
         cmd.Parameters.Add(new OracleParameter("p_pbno", OracleDbType.Varchar2, pbno, ParameterDirection.Input));
         ...
     }
     ```
2. **File Upload Verification (Magic Bytes Check):**
   - Do NOT trust file extensions (`.jpg`, `.png`).
   - Validate the first 3-4 file header bytes before processing or saving to DB:
     - JPEG: starts with `0xFF, 0xD8, 0xFF`
     - PNG: starts with `0x89, 0x50, 0x4E, 0x47`
   - Hard limit: 5MB maximum upload size.
3. **LAN Workstation IP Access Control:**
   - **HR (Page 1)** and **Security (Pages 2.1 & 2.2)** have **NO login passwords**. They are anonymous, high-speed pages protected solely by authorized LAN IP matching (`Request.UserHostAddress`) against `TBL_SYSTEM_CONFIG`.
   - **IT User (Page 3)** and **IT Admin (Page 4)** require standard Forms/Session authentication via `Login.aspx`.
4. **Audit Trail (Every Modification):**
   - Any card creation, security approval, rejection, or handover must log `CLIENT_IP`, `HOST_NAME`, and `TIMESTAMP` into `TBL_PUNCH_CARDS_AUDIT`.

---

## 4. DOMAIN RULES & BUSINESS LOGIC (Non-Negotiable)

* **Card Dimensions:** Exact CR-80 standard:
  - Physical: `54.00mm` (width) × `86.00mm` (height).
  - Digital (300 DPI): `638` pixels × `1016` pixels.
  - Print Engine: Direct CSS `@page { size: 54mm 86mm; margin: 0; }`.
* **Category Colors & Auto-Fill:**
  - `OFF` (Officers): Red (`#ff0606`)
  - `WKM` (Workman): Blue (`#0000ff`)
  - `CON` (Contract / TBO): Green (`#20A648`)
  - As soon as portrait is uploaded, client-side BiRefNet Web Worker removes background and fills the exact category hex automatically.
* **Division Header Text (White text on Category-Colored Box):**
  - For `OFF` & `CON`:
    - Dept 810 / 820 ➔ *"Accessories Design, Lucknow"*
    - Dept 999 ➔ *"Accessories Complex, Lucknow"*
    - All other depts ➔ *"Accessories Division, Lucknow"*
* **Back Side Specifications (54mm × 86mm CR-80, 300 DPI):**
  - **Header:** Left-aligned official HAL Logo + Right-aligned bilingual title: **अनुदेश / INSTRUCTIONS**.
  - **5 Statutory Bilingual Rules:**
    1. कृपया ड्यूटी पर धारण कर प्रदर्शित करें। / *DISPLAY WHILE ON DUTY.*
    2. इसकी सुरक्षा के लिए धारक उत्तरदायी होगा। / *HOLDER IS RESPONSIBLE FOR SAFE CUSTODY.*
    3. कार्ड खोने की सूचना पुलिस एवं एच.ए.एल. सुरक्षा विभाग को तत्काल दें। / *REPORT LOSS OF CARD TO POLICE STATION / HAL SECURITY.*
    4. अहस्तांतरणीय / *NON TRANSFERABLE.*
    5. यदि कही पाएँ, तो पुलिस स्टेशन को सुपुर्द करें। / *IF FOUND, HAND OVER TO POLICE STATION.*
       अथवा / *OR*
       बिना डाक टिकट लगाए इसे निम्न पते पर भेज दें।
       **सुरक्षा प्रमुख / HEAD OF SECURITY**
       **HINDUSTAN AERONAUTICS LIMITED (ACCESSORIES DIVISION)**
       **FAIZABAD ROAD, LUCKNOW (U.P.) – 226016**
  - **Emergency Directory Contacts:**
    `TELE :` [Landline] | `EXTN. No. :` [Extension] | `Exchange Nos. :` [Exchange]
  - **IT Admin Editable:** Backside text and telephone numbers live in `TBL_SYSTEM_CONFIG` and are editable on Page 4 (Admin Console).
* **Global Security Signature:** Controlled strictly on Page 4 by IT Admin. HR and Security cannot alter or re-upload this.
* **Security Rejection:** Security officer CANNOT reject without typing a defect reason. Logged in audit table.
* **Air-Gapped / Offline Requirement:** Visual Studio 2026 / IIS on offline LAN PC. Zero CDN links, zero Google Fonts, zero online NuGet feeds. All vendor libraries in `Scripts/vendor`, fonts in `Content/fonts`.

---

## 5. CURRENT STATE & PROGRESS

* **Updated:** 2026-10-03
* **Overall Progress:** 65% (HR Badging, Security Approval Desk, Gate Handover Counter, and Oracle 11g backend complete)
* **Active Branch:** `main`
* **Next Priority:** `T010` (Page 3 IT Print Spooler with borderless 54mm x 86mm 300 DPI CSS `@page` engine)

---

## 6. TASK MEMORY STATE (TMS)

### TASKS_TODO:
- [ ] **T010:** Page 3 IT Print Spooler with borderless 54mm x 86mm 300 DPI CSS `@page` engine.
- [ ] **T011:** Page 4 IT Admin Console (Global Signature upload, Backside Guidelines editor, Role assignments).
- [ ] **T012:** Excel export generator (Monthly, Quarterly, Date Range, SLNO Range).
- [ ] **T013:** Bulk Approve / Bulk Reject on Table 2 with Review Grid and batch audit.
- [ ] **T014:** Bulk Print on Table 5 with SLNO range and chunked canvas rendering.
- [ ] **T015:** Shared bulk-selection script (`Scripts/common/bulk-selection.js`).
- [ ] **T016:** Access Model enforcement: FormsAuth for Pages 3-4, IP allow-list for Pages 1-2.
- [ ] **T017:** Offline setup: local nuget feed, `src/nuget.config`, vendor scripts, offline verification.

### TASKS_DONE:
- [x] **D001:** Complete 13-Pillar Documentation Suite (PRD, TRD, ARD, Security, UI/UX, Testing, etc.)
- [x] **D002:** Master System Index `README.md`
- [x] **D003:** Deep Project Manual `README2.md`
- [x] **D004:** PCPS Master Brain rule registered in `.agents/rules/pcps_brain.md`
- [x] **T000:** Scaffold `src/` solution (`PCPS.Core`, `PCPS.Data`, `PCPS.Web`, `PCPS.Server`) + Oracle 11g database tables & triggers executed.
- [x] **T001:** Build Page 1 HR Form with Live 54x86mm Canvas Preview (638x1016px) & Auto Category Color fill.
- [x] **T002A:** Built DivisionResolver (Dept Code + Category ➔ bilingual division text).
- [x] **T002:** Implemented PBNO auto-fetch logic calling Oracle 11g (`TELDIR_EMP_INFO` join `empmast_erp_tab_unicode`).
- [x] **T005:** Dual-sided Canvas Card Preview (Front/Back toggle) at exact 300 DPI scale.
- [x] **T006:** Table 1 (HR Created Records Register) with live refresh and status badges.
- [x] **T007:** Page 2.1 Security Approval Queue with full card modal, 1-click Approve, and Reject with mandatory remarks.
- [x] **T008:** Table 3 Historical Audit Register with color-coded rows (Pending Yellow, Approved Green, Rejected Red).
- [x] **T009:** Dedicated Sub-Page 2.2 Security Card Handover Counter (`Card_Handover.aspx`) with "Emp Received" timestamp toggle, batch handover, and gate inspection modal.
