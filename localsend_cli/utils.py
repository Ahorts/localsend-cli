import time
import mimetypes

def human_size(n):
    """Converts bytes to a human-readable string."""
    for unit in ["B", "KB", "MB", "GB"]:
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"

def get_mime_type(filename):
    """Guesses the MIME type of a file based on its extension."""
    mime, _ = mimetypes.guess_type(filename)
    return mime or "application/octet-stream"

def progress_reader(fh, total, chunk=65536):
    """Generator that reads from a file-like object and prints progress."""
    sent = 0
    start = time.time()
    while True:
        chunk_data = fh.read(chunk)
        if not chunk_data:
            break
        sent += len(chunk_data)
        pct = sent / total * 100
        elapsed = time.time() - start
        speed = sent / elapsed if elapsed > 0 else 0
        print(f"\r  {pct:5.1f}%  {human_size(sent)}/{human_size(total)}  {human_size(speed)}/s   ", end="", flush=True)
        yield chunk_data
    print()
