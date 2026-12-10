pos = window.location.hash.indexOf("section=");
name = window.location.hash.substring(pos + 8);
document.write(decodeURIComponent(name));