pos = window.location.hash.indexOf("section=");
name = window.location.hash.substring(pos + 8);
sanitizedName = DOMPurify.sanitize(decodeURIComponent(name));
document.write(sanitizedName);