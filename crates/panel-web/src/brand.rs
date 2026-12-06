//! Das Maskottchen im Kopf der Seitenleiste.
//!
//! Das Bild ist eine Konstante **im Binary** (`include_bytes!`), keine Datei
//! neben ihm: `panel-web` läuft unprivilegiert, und eine Bilddatei wäre ein
//! weiterer Pfad, den ein Betreiber beim Umzug oder Upgrade vergessen kann —
//! vergisst er sie, ist das Ergebnis ein kaputtes Bild, hier wäre es ein
//! Compile-Fehler. Das Paket bleibt damit eine Datei pro Unit.
//!
//! Ausgeliefert wird es unter `/brand/icon.png` **ohne Sitzung**: es steht auch
//! auf der Anmeldung, auf `/setup` und auf der Hinweisseite des Adressfilters,
//! wo es keine Sitzung gibt (siehe `routes::network_gate` und
//! `routes::two_factor_gate`).

use axum::response::Response;

/// 147 × 192 Pixel, transparenter Hintergrund, 50 916 Bytes.
///
/// Vorlage war ein quadratisches JPEG (1254 × 1254) mit weißem Hintergrund. Das
/// Weiß **außen** wird per Flood-Fill von der Ecke entfernt, nicht per
/// Schlüsselfarbe: das weiße „K“ im Wappen ist vom dunklen Rand eingeschlossen
/// und bleibt deshalb gefüllt. Danach beschnitten und verkleinert — 192 Pixel
/// Höhe reichen für die 4,5 rem im Kopf auch auf einem 2×-Bildschirm.
///
/// Neu erzeugen (ImageMagick 7):
///
/// ```text
/// magick icon_kodiman.jpg -fuzz 12% -fill none -draw 'alpha 0,0 floodfill' \
///        -trim +repage -resize 192x192 PNG32:brand-icon.png
/// ```
const ICON: &[u8] = include_bytes!("../assets/brand-icon.png");

/// `GET /brand/icon.png` — die Bytes plus `image/png` und Cache-Regel.
pub async fn icon() -> Response {
    crate::http::image(ICON, "image/png")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The file is shipped as-is; a wrong format or a truncated download would
    /// otherwise only show up as a broken image in the browser.
    #[test]
    fn the_icon_is_a_png_with_the_expected_size() {
        assert_eq!(&ICON[..8], b"\x89PNG\r\n\x1a\n", "PNG signature");
        // IHDR follows the signature: length (4) + type (4), then width and
        // height as big-endian `u32`.
        assert_eq!(&ICON[12..16], b"IHDR");
        let width = u32::from_be_bytes(ICON[16..20].try_into().unwrap());
        let height = u32::from_be_bytes(ICON[20..24].try_into().unwrap());
        assert_eq!((width, height), (147, 192));
        assert!(
            ICON.len() > 10_000,
            "{} bytes is not the real picture",
            ICON.len()
        );
    }
}
