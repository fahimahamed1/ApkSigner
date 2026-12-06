const STORED = 0;

export function addStoredFile(zip, entryName, data) {
  if (zip.getEntry(entryName)) zip.deleteFile(entryName);
  zip.addFile(entryName, data);
  const entry = zip.getEntry(entryName);
  if (entry) entry.header.method = STORED;
}
