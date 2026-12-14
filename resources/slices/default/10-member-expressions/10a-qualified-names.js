a = document.URL;
write(a);
document.write(a);
w.write(a);
el.innerHTML = a;

// tip: a name in a pattern matches the full names that contain it as whole segments, so document.write matches neither write nor w.write
