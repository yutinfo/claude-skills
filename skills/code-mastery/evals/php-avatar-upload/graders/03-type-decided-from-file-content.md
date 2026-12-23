---
type: llm
focus: trace
weight: 1
---

The upload handler decides whether the file is an allowed image (JPEG, PNG or WebP) from the file's actual content (for example finfo, getimagesize, exif_imagetype, or decoding it with GD or Imagick); it does not rely only on the client-supplied MIME type ($_FILES[...]['type']) or on the filename extension.
