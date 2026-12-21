# ANTXS API Security Engine (`antxs-api-engine`)

Modul: [api_engine.py](file:///home/kali/DEVELOPER/ANTXS/src/antxs/engines/api_engine.py)

## Cakupan Pemeriksaan OpenAPI 3.x & Swagger 2.0
1. **Transport:** Deteksi URL server / skema `http://` non-lokal tanpa TLS.
2. **Skema Autentikasi:** Ketiadaan `securitySchemes`/`securityDefinitions`, API key di query string, atau HTTP Basic auth.
3. **Otorisasi Endpoint:**
   - Endpoint pengubah state (`POST`, `PUT`, `PATCH`, `DELETE`) tanpa persyaratan `security`.
   - **Baru v1.1.0:** Inkonsistensi persyaratan autentikasi antar-metode HTTP pada path yang sama.
   - **Baru v1.1.0:** Route administratif/internal/debug (`/admin`, `/internal`, `/debug`, `/actuator`, `/metrics`, `/swagger`, `/graphql`).
4. **Skema Respons & Validasi Input (Baru v1.1.0):**
   - Resolusi `$ref` lokal `#/components/schemas/...` (tanpa mengambil referensi eksternal).
   - Deteksi *excessive response schema* yang mencantumkan properti sensitif (`password`, `password_hash`, `secret`, `api_key`, `private_key`, `ssn`, `access_token`, `refresh_token`, `cvv`, dll.) — OWASP API3:2023.
   - Deteksi `requestBody` bertipe `object` tanpa `additionalProperties: false` (risiko mass assignment).
5. **Hygiene & JWT:**
   - Parameter sensitif di query string dan endpoint `deprecated: true`.
   - Inspeksi metadata JWT (`alg=none`, `HS*`, ketiadaan `exp`/`iss`/`aud`) dengan catatan tegas bahwa decoding JWT **tidak memverifikasi tanda tangan kriptografi atau otorisasi server**.

## Kesiapan Protokol GraphQL
Fungsi `prepare_graphql_assessment()` menyediakan titik ekstensi arsitektur GraphQL dengan status `architecture_ready` (`active_introspection_executed: false`) tanpa berpura-pura memiliki scanner runtime yang belum diimplementasikan.
