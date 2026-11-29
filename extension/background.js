// Adds "Check this link" to the right-click menu. The link is passed after "#",
// which never leaves the browser.
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({ id: "check-link", title: "Check this link for phishing signs", contexts: ["link"] });
});

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId !== "check-link" || !info.linkUrl) return;
  chrome.windows.create({
    url: chrome.runtime.getURL("popup.html") + "#" + encodeURIComponent(info.linkUrl),
    type: "popup",
    width: 440,
    height: 560,
  });
});
