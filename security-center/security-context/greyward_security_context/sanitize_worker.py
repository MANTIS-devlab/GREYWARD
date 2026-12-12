"""Decode and verify one metadata-stripped copy using inherited file descriptors."""
import os
import resource
import sys
import warnings

MAX_PIXELS = 20_000_000
IMAGE_FORMATS = {
    ".jpeg": "JPEG", ".jpg": "JPEG", ".png": "PNG", ".webp": "WEBP",
    ".tif": "TIFF", ".tiff": "TIFF",
}


def rewrite_pdf(source, output):
    import pikepdf

    with pikepdf.open(source, attempt_recovery=False) as pdf:
        if pdf.is_encrypted:
            raise ValueError("encrypted PDF")
        for obj in pdf.objects:
            if isinstance(obj, pikepdf.Dictionary) and (
                obj.get("/Type") == pikepdf.Name("/Sig") or "/ByteRange" in obj
            ):
                raise ValueError("signed PDF")
        if "/Info" in pdf.trailer:
            del pdf.docinfo
        if "/Metadata" in pdf.Root:
            del pdf.Root.Metadata
        pdf.save(output, fix_metadata_version=False, preserve_pdfa=False)
    output.seek(0)
    with pikepdf.open(output, attempt_recovery=False) as verified:
        if "/Info" in verified.trailer or "/Metadata" in verified.Root:
            raise ValueError("metadata present in rewritten PDF")


def rewrite_image(source, output, image_format):
    from PIL import Image, ImageOps

    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    warnings.simplefilter("error", Image.DecompressionBombWarning)
    with Image.open(source, formats=[image_format]) as original:
        if original.n_frames != 1 or original.width * original.height > MAX_PIXELS:
            raise ValueError("image exceeds frame or pixel limit")
        oriented = ImageOps.exif_transpose(original)
        if oriented.mode == "P" or "transparency" in oriented.info:
            oriented = oriented.convert("RGBA" if oriented.has_transparency_data else "RGB")
        oriented.info.clear()
        if hasattr(oriented, "tag_v2"):
            oriented.tag_v2.clear()
        oriented.save(output, format=image_format)
    output.seek(0)
    with Image.open(output, formats=[image_format]) as verified:
        verified.load()
        if verified.size != oriented.size or verified.n_frames != 1:
            raise ValueError("rewritten image dimensions changed")


def main():
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024**2,) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024**2,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (29, 30))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with os.fdopen(0, "rb") as source, os.fdopen(1, "r+b") as output:
        suffix = sys.argv[1]
        if suffix == ".pdf":
            rewrite_pdf(source, output)
        else:
            rewrite_image(source, output, IMAGE_FORMATS[suffix])


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit(1)
