const express = require("express");
const axios = require("axios");
const cors = require("cors");
require("dotenv").config();

const app = express();
app.use(cors());
app.use(express.json());

const API_KEY = process.env.VT_API_KEY;
const PORT = 5000;

// --- Popular brands for impersonation check ---
const popularBrands = ["google.com", "facebook.com", "amazon.com", "twitter.com", "youtube.com"];

// --- Utility: Levenshtein distance ---
function levenshtein(a, b) {
  if (!a.length) return b.length;
  if (!b.length) return a.length;

  const matrix = [];
  for (let i = 0; i <= b.length; i++) matrix[i] = [i];
  for (let j = 0; j <= a.length; j++) matrix[0][j] = j;

  for (let i = 1; i <= b.length; i++) {
    for (let j = 1; j <= a.length; j++) {
      if (b[i - 1] === a[j - 1]) matrix[i][j] = matrix[i - 1][j - 1];
      else matrix[i][j] = Math.min(
        matrix[i - 1][j - 1] + 1,
        Math.min(matrix[i][j - 1] + 1, matrix[i - 1][j] + 1)
      );
    }
  }
  return matrix[b.length][a.length];
}

// --- Check brand impersonation ---
function checkBrandImpersonation(url) {
  const domain = url.replace(/^https?:\/\//, "").split("/")[0].toLowerCase();
  for (const brand of popularBrands) {
    const distance = levenshtein(domain, brand);
    const similarity = 1 - distance / Math.max(domain.length, brand.length);
    if (similarity > 0.7 && domain !== brand) {
      return { suspicious: true, brand };
    }
  }
  return { suspicious: false };
}

// --- Categorize URL ---
function categorizeURL(url, stats) {
  const lower = url.toLowerCase();
  if (stats.malicious > 0) return "Malware";
  if (stats.suspicious > 0) return "Phishing";
  if (lower.includes("scam") || lower.includes("fake") || lower.includes("shop")) return "Scam / Fake E-commerce";
  if (lower.includes("adult") || lower.includes("porn") || lower.includes("xxx")) return "Adult / Unsafe content";
  return "Safe";
}

// --- Suggestion / Recommendation ---
function suggestSafeAlternative(url) {
  const domain = url.replace(/^https?:\/\//, "").split("/")[0].toLowerCase();
  const { suspicious, brand } = checkBrandImpersonation(url);
  if (suspicious) return `Warning: Did you mean ${brand}? Do not enter credentials on this site.`;
  if (url.toLowerCase().includes("phishing") || url.toLowerCase().includes("scam")) {
    return "Warning: This URL is potentially dangerous. Do not enter credentials.";
  }
  return null;
}

// --- Delay helper ---
const delay = (ms) => new Promise(resolve => setTimeout(resolve, ms));

// --- API endpoint ---
app.post("/check-url", async (req, res) => {
  let { url } = req.body;

  if (!url || url.trim() === "") return res.status(400).json({ error: "URL is required" });

  // Add http:// if missing
  if (!/^https?:\/\//.test(url)) url = "http://" + url;

  try {
    // --- Submit URL to VirusTotal ---
    const submitResponse = await axios.post(
      "https://www.virustotal.com/api/v3/urls",
      `url=${encodeURIComponent(url)}`,
      { headers: { "x-apikey": API_KEY, "Content-Type": "application/x-www-form-urlencoded" } }
    );

    const analysisId = submitResponse.data.data.id;
    let stats = null;

    // --- Poll VirusTotal (max 3 tries) ---
    for (let i = 0; i < 3; i++) {
      await delay(5000); // wait 5 sec
      const resultResponse = await axios.get(
        `https://www.virustotal.com/api/v3/analyses/${analysisId}`,
        { headers: { "x-apikey": API_KEY } }
      );
      stats = resultResponse.data.data.attributes.stats;
      if (stats.malicious > 0 || stats.suspicious > 0 || stats.harmless > 0) break;
    }

    // --- Determine status ---
    let status = "Safe 🟢";

    // Heuristic fallback
    const heuristicKeywords = ["eicar", "malware", "phishing", "test"];
    const urlLower = url.toLowerCase();

    if (stats.malicious > 0) status = "Dangerous 🔴";
    else if (stats.suspicious > 0) status = "Suspicious 🟡";
    else if (heuristicKeywords.some(word => urlLower.includes(word))) status = "Suspicious 🟡";

    // --- Category & Suggestion ---
    const category = categorizeURL(url, stats);
    const suggestion = suggestSafeAlternative(url);

    res.json({
      url,
      status,
      category,
      malicious: stats.malicious,
      suspicious: stats.suspicious,
      harmless: stats.harmless,
      suggestion
    });

  } catch (error) {
    console.error(error.message);
    res.status(500).json({ error: "Error checking URL" });
  }
});

// --- Start server ---
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
