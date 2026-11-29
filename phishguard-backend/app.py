import os
import time
import uuid
import threading
from datetime import datetime, timezone
from collections import Counter
from flask import Flask, request, jsonify
from flask_cors import CORS
from dotenv import load_dotenv
from supabase import create_client, Client

from ml.ensemble import HybridScorer, AdvancedNLPAnalyzer
from ml.bec_analyzer import BECAnalyzer
from analyzers.url_analyzer import URLAnalyzer
from analyzers.header_analyzer import EmailHeaderAnalyzer
from analyzers.sentiment_analyzer import PsychologicalTriggerAnalyzer
from ml.url_analyzer import URLFeatureExtractor
from ml.header_analyzer import HeaderAnalyzer
from analyzers.web_scraper import LiveWebpageAnalyzer

# Load environment variables
load_dotenv()

app = Flask(__name__)
CORS(app)

# Initialize global components
print("Initializing models and analyzers...")
try:
    hybrid_scorer = HybridScorer()
    url_analyzer = URLAnalyzer()
    header_analyzer = EmailHeaderAnalyzer()
    sentiment_analyzer = PsychologicalTriggerAnalyzer()
    # New advanced analyzers (Task 1-3)
    adv_url_analyzer = URLFeatureExtractor()
    adv_header_analyzer = HeaderAnalyzer()
    adv_nlp_analyzer = AdvancedNLPAnalyzer()
    bec_analyzer = BECAnalyzer()
    web_scraper = LiveWebpageAnalyzer()
    MODELS_LOADED = True
    print("All models loaded successfully.")
except Exception as e:
    print(f"Error loading models: {e}")
    MODELS_LOADED = False

# Initialize Supabase
supabase_url = os.getenv("SUPABASE_URL")
supabase_key = os.getenv("SUPABASE_KEY")
supabase: Client = None

if supabase_url and supabase_key:
    try:
        supabase = create_client(supabase_url, supabase_key)
        print("Supabase client initialized.")
    except Exception as e:
        print(f"WARNING: Supabase init failed: {e}")
else:
    print("WARNING: Supabase credentials not found. Using in-memory store only.")

# ---------- In-memory scan store (always-available fallback) ----------
_scan_store_lock = threading.Lock()
_scan_store: list = []  # most-recent-first

def _save_scan(record: dict):
    """Save scan to in-memory store AND attempt Supabase in background."""
    # Ensure required fields
    record.setdefault('id', str(uuid.uuid4()))
    record.setdefault('created_at', datetime.now(timezone.utc).isoformat())

    # Save to memory immediately
    with _scan_store_lock:
        _scan_store.insert(0, record)
        # Keep only last 200
        if len(_scan_store) > 200:
            _scan_store.pop()

    # Try Supabase in background thread (non-blocking)
    if supabase:
        def _bg_insert():
            try:
                supabase.table('scans').insert(record).execute()
            except Exception as e:
                print(f"Supabase write error (non-blocking): {e}")
        threading.Thread(target=_bg_insert, daemon=True).start()

def _get_all_scans():
    """Return scans from in-memory store, supplemented by Supabase if available."""
    # Always grab in-memory data first (guaranteed to have current session scans)
    with _scan_store_lock:
        mem_data = list(_scan_store[:50])

    # Try Supabase in background, but only use it if it returns more data
    if supabase:
        result_holder = [None]
        def _bg_fetch():
            try:
                resp = supabase.table('scans').select('*').order('created_at', desc=True).limit(50).execute()
                result_holder[0] = resp.data
            except Exception as e:
                print(f"Supabase read error: {e}")
        t = threading.Thread(target=_bg_fetch, daemon=True)
        t.start()
        t.join(timeout=5)
        if result_holder[0] and len(result_holder[0]) > len(mem_data):
            return result_holder[0]

    return mem_data

def calculate_composite_score(nlp_score, sentiment_score, url_score, header_score=0, include_header=False):
    """Compute composite risk score (legacy, kept for backward compat)."""
    if include_header:
        return int((nlp_score * 0.40) + (sentiment_score * 0.20) + (header_score * 0.25) + (url_score * 0.15))
    else:
        return int((nlp_score * 0.50) + (sentiment_score * 0.25) + (url_score * 0.25))

def calculate_enhanced_composite(
    nlp_score, manipulation_score, url_score, header_score=0,
    brand_cred_score=0, include_header=False
):
    """Enhanced composite scoring with max-preserving fusion.
    Prevents strong signals from being diluted by weak ones.
    """
    # Weighted average component
    if include_header:
        weighted_avg = (
            (nlp_score * 0.30) + (manipulation_score * 0.20) +
            (url_score * 0.20) + (header_score * 0.20) +
            (brand_cred_score * 0.10)
        )
    else:
        weighted_avg = (
            (nlp_score * 0.375) + (manipulation_score * 0.25) +
            (url_score * 0.25) + (brand_cred_score * 0.125)
        )
    
    # Max-preserving: don't let averaging dilute the strongest signal
    max_signal = max(nlp_score, manipulation_score, url_score, header_score if include_header else 0)
    
    # Final = 60% weighted average + 40% strongest signal
    # This means a clear phishing signal in ANY dimension pushes the score up
    final = int(0.60 * weighted_avg + 0.40 * max_signal)
    return min(100, final)

def determine_risk_level(score):
    if score < 30: return "LOW"
    if score < 55: return "MEDIUM"
    if score < 80: return "HIGH"
    return "CRITICAL"

@app.route('/api/analyze/email', methods=['POST'])
def analyze_email():
    """Analyze email body text."""
    try:
        data = request.json
        if not data or 'text' not in data:
            return jsonify({"error": "Missing required field: text"}), 400
            
        text = data['text']
        subject = data.get('subject', '')
        full_text = f"{subject}\n\n{text}"
        
        if len(full_text.strip()) < 5:
            return jsonify({"error": "Text too short"}), 400

        # Run existing analyzers
        nlp_res = hybrid_scorer.score(full_text)
        sentiment_res = sentiment_analyzer.analyze(full_text)
        
        # Extract and analyze URLs (existing + advanced)
        urls = url_analyzer.extract_all_urls(full_text)
        url_results = [url_analyzer.analyze(u) for u in urls]
        adv_url_results = [adv_url_analyzer.analyze_url(u) for u in urls]
        max_url_score = max([r['risk_score'] for r in url_results]) if url_results else 0
        max_adv_url_score = max([r['final_score'] for r in adv_url_results]) if adv_url_results else 0
        
        # Run new advanced NLP analyzer
        adv_nlp_res = adv_nlp_analyzer.analyze(full_text, html_content=text)
        manipulation_score = adv_nlp_res['breakdown']['urgency_dimensions']['manipulation_score']
        brand_cred_score = min(100, adv_nlp_res['breakdown']['brand_body_mismatch']['risk_score'] + adv_nlp_res['breakdown']['credential_request']['risk_score'])
        
        # Run BEC & Credential Harvesting analysis
        bec_res = bec_analyzer.analyze(full_text, subject=subject, sender=data.get('sender', ''))
        bec_threat_score = bec_res['threat_score']
        
        # Calculate composite score (enhanced)
        sentiment_score = int(sentiment_res['manipulation_score'] * 100)
        combined_url = max(max_url_score, max_adv_url_score)
        composite_score = calculate_enhanced_composite(
            nlp_res['risk_score'], manipulation_score, combined_url,
            brand_cred_score=brand_cred_score, include_header=False
        )
        
        # BEC override: if Urgency-Loss Loop triggered, enforce minimum score of 65
        if bec_res['minimum_threshold_triggered']:
            composite_score = max(composite_score, 65)
        
        # BEC score boosts composite (25% blend)
        composite_score = min(100, int(composite_score * 0.75 + bec_threat_score * 0.25))
        risk_level = determine_risk_level(composite_score)
        
        # Prepare result (existing fields preserved + BEC analysis)
        result = {
            "nlp_analysis": nlp_res,
            "sentiment_analysis": sentiment_res,
            "url_analysis": url_results,
            "composite_risk_score": composite_score,
            "risk_level": risk_level,
            # BEC Intelligence output
            "bec_analysis": {
                "threat_score": bec_threat_score,
                "minimum_threshold_triggered": bec_res['minimum_threshold_triggered'],
                "detected_tactics": bec_res['detected_tactics'],
                "tactic_names": bec_res['tactic_names'],
                "detailed_verdict": bec_res['detailed_verdict'],
                "bec_indicators": bec_res['bec_indicators']
            },
            "analysis_breakdown": {
                "nlp_ensemble": {"score": nlp_res['risk_score'], "weight": "30%"},
                "advanced_manipulation": {"score": manipulation_score, "weight": "20%", "details": adv_nlp_res['breakdown']['urgency_dimensions']},
                "url_analysis_advanced": {"score": combined_url, "weight": "20%", "details": adv_url_results},
                "brand_credential": {"score": brand_cred_score, "weight": "10%", "brand_mismatch": adv_nlp_res['breakdown']['brand_body_mismatch'], "credential_request": adv_nlp_res['breakdown']['credential_request']},
                "link_text_mismatch": adv_nlp_res['breakdown']['link_text_mismatch'],
                "bec_intelligence": {"score": bec_threat_score, "weight": "25% blend"}
            }
        }
        
        # Save scan record
        preview = full_text[:100] + "..." if len(full_text) > 100 else full_text
        _save_scan({
            "scan_type": "email",
            "input_preview": preview,
            "risk_score": composite_score,
            "risk_level": risk_level,
            "sklearn_prob": nlp_res.get('sklearn_probability', 0),
            "transformer_prob": nlp_res.get('transformer_probability', 0),
            "flags_triggered": nlp_res.get('flags', []) + [t['tactic'] for t in bec_res['detected_tactics']],
            "psychological_triggers": sentiment_res.get('trigger_scores', {}),
            "impersonated_brands": sentiment_res.get('impersonated_brands', []),
            "url_analysis": url_results,
            "full_result": result
        })
            
        return jsonify(result), 200
        
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/analyze/url', methods=['POST'])
def analyze_url():
    """Analyze a single URL and its live webpage content."""
    try:
        data = request.json
        if not data or 'url' not in data:
            return jsonify({"error": "Missing required field: url"}), 400
            
        url = data['url']
        if len(url.strip()) < 4:
            return jsonify({"error": "URL too short"}), 400

        # 1. Static URL Analysis
        result = url_analyzer.analyze(url)
        adv_result = adv_url_analyzer.analyze_url(url)
        static_score = max(result['risk_score'], adv_result['final_score'])
        
        # 2. Live Webpage Scraping & Analysis
        scrape_result = web_scraper.scrape_and_analyze(url)
        live_score = scrape_result.get('live_risk_score', 0)
        
        # 3. NLP Analysis on Scraped Text
        nlp_score = 0
        nlp_breakdown = {}
        if scrape_result.get('success') and scrape_result.get('visible_text'):
            adv_nlp_res = adv_nlp_analyzer.analyze(
                scrape_result['visible_text'], 
                html_content=scrape_result.get('html_content', '')
            )
            nlp_score = adv_nlp_res['final_score']
            nlp_breakdown = adv_nlp_res['breakdown']
            scrape_result['flags'].extend(adv_nlp_res.get('flags', []))
        
        # 4. Final Risk Calculation
        final_score = max(static_score, live_score, nlp_score)
        risk_level = determine_risk_level(final_score)
        
        # Merge results for response
        result['risk_score'] = final_score
        result['risk_level'] = risk_level
        result['analysis_breakdown'] = adv_result
        
        # Add Live Webpage breakdown
        result['live_webpage_analysis'] = {
            "success": scrape_result.get('success'),
            "error": scrape_result.get('error'),
            "scraped_title": scrape_result.get('scraped_title'),
            "live_risk_score": live_score,
            "nlp_analysis_score": nlp_score,
            "nlp_breakdown": nlp_breakdown,
            "flags": scrape_result.get('flags', [])
        }
        
        all_flags = result.get('flags', []) + adv_result.get('flags', []) + scrape_result.get('flags', [])
        
        # Save scan record
        _save_scan({
            "scan_type": "url",
            "input_preview": url,
            "risk_score": final_score,
            "risk_level": risk_level,
            "flags_triggered": all_flags,
            "url_analysis": result,
            "live_analysis": result['live_webpage_analysis'],
            "full_result": result
        })
            
        return jsonify(result), 200
        
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/analyze/headers', methods=['POST'])
def analyze_headers():
    """Analyze email headers."""
    try:
        data = request.json
        if not data or 'headers' not in data:
            return jsonify({"error": "Missing required field: headers"}), 400
            
        headers_text = data['headers']
        if len(headers_text.strip()) < 10:
            return jsonify({"error": "Headers too short"}), 400

        result = header_analyzer.analyze(headers_text)
        adv_result = adv_header_analyzer.analyze_headers(headers_text)
        final_score = max(result['risk_score'], adv_result['final_score'])
        risk_level = determine_risk_level(final_score)
        
        result['risk_score'] = final_score
        result['risk_level'] = risk_level
        result['analysis_breakdown'] = adv_result
        
        # Save scan record
        preview = headers_text[:100] + "..." if len(headers_text) > 100 else headers_text
        _save_scan({
            "scan_type": "headers",
            "input_preview": preview,
            "risk_score": final_score,
            "risk_level": risk_level,
            "flags_triggered": result.get('flags', []) + adv_result.get('flags', []),
            "header_analysis": result,
            "full_result": result
        })
            
        return jsonify(result), 200
        
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/analyze/full', methods=['POST'])
def analyze_full():
    """Full analysis including text, URLs, and headers."""
    try:
        data = request.json
        if not data or 'text' not in data or 'headers' not in data:
            return jsonify({"error": "Missing required fields: text or headers"}), 400
            
        text = data['text']
        subject = data.get('subject', '')
        headers_text = data['headers']
        full_text = f"{subject}\n\n{text}"
        
        # Run existing analyzers
        nlp_res = hybrid_scorer.score(full_text)
        sentiment_res = sentiment_analyzer.analyze(full_text)
        header_res = header_analyzer.analyze(headers_text)
        
        urls = url_analyzer.extract_all_urls(full_text)
        url_results = [url_analyzer.analyze(u) for u in urls]
        max_url_score = max([r['risk_score'] for r in url_results]) if url_results else 0
        
        # Run advanced analyzers
        adv_url_results = [adv_url_analyzer.analyze_url(u) for u in urls]
        max_adv_url_score = max([r['final_score'] for r in adv_url_results]) if adv_url_results else 0
        adv_header_res = adv_header_analyzer.analyze_headers(headers_text)
        
        # Extract sender domain from headers for NLP brand mismatch
        parsed_hdrs = adv_header_analyzer.parse_raw_headers(headers_text)
        sender_domain = ''
        from_hdr = parsed_hdrs.get('from', '')
        if '@' in from_hdr:
            sender_domain = from_hdr.split('@')[-1].split('>')[0].strip()
        
        adv_nlp_res = adv_nlp_analyzer.analyze(full_text, html_content=text, sender_domain=sender_domain)
        manipulation_score = adv_nlp_res['breakdown']['urgency_dimensions']['manipulation_score']
        brand_cred_score = min(100, adv_nlp_res['breakdown']['brand_body_mismatch']['risk_score'] + adv_nlp_res['breakdown']['credential_request']['risk_score'])
        
        combined_url = max(max_url_score, max_adv_url_score)
        combined_header = max(header_res['risk_score'], adv_header_res['final_score'])
        
        composite_score = calculate_enhanced_composite(
            nlp_res['risk_score'], manipulation_score, combined_url,
            header_score=combined_header, brand_cred_score=brand_cred_score,
            include_header=True
        )
        risk_level = determine_risk_level(composite_score)
        
        result = {
            "nlp_analysis": nlp_res,
            "sentiment_analysis": sentiment_res,
            "header_analysis": header_res,
            "url_analysis": url_results,
            "composite_risk_score": composite_score,
            "risk_level": risk_level,
            "analysis_breakdown": {
                "nlp_ensemble": {"score": nlp_res['risk_score'], "weight": "30%"},
                "advanced_manipulation": {"score": manipulation_score, "weight": "20%", "details": adv_nlp_res['breakdown']['urgency_dimensions']},
                "url_analysis_advanced": {"score": combined_url, "weight": "20%", "details": adv_url_results},
                "header_analysis_advanced": {"score": combined_header, "weight": "20%", "details": adv_header_res},
                "brand_credential": {"score": brand_cred_score, "weight": "10%", "brand_mismatch": adv_nlp_res['breakdown']['brand_body_mismatch'], "credential_request": adv_nlp_res['breakdown']['credential_request']},
                "link_text_mismatch": adv_nlp_res['breakdown']['link_text_mismatch'],
            }
        }
        
        # Save scan record
        preview = full_text[:100] + "..." if len(full_text) > 100 else full_text
        all_flags = nlp_res.get('flags', []) + header_res.get('flags', []) + adv_nlp_res.get('flags', []) + adv_header_res.get('flags', [])
        _save_scan({
            "scan_type": "full",
            "input_preview": preview,
            "risk_score": composite_score,
            "risk_level": risk_level,
            "sklearn_prob": nlp_res.get('sklearn_probability', 0),
            "transformer_prob": nlp_res.get('transformer_probability', 0),
            "flags_triggered": all_flags,
            "psychological_triggers": sentiment_res.get('trigger_scores', {}),
            "impersonated_brands": sentiment_res.get('impersonated_brands', []),
            "header_analysis": header_res,
            "url_analysis": url_results,
            "full_result": result
        })
            
        return jsonify(result), 200
        
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/history', methods=['GET'])
def get_history():
    """Get last 50 scans (Supabase with in-memory fallback)."""
    try:
        data = _get_all_scans()
        return jsonify(data), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Return scanning statistics."""
    try:
        data = _get_all_scans()
        
        total_scans = len(data)
        phishing_detected = sum(1 for row in data if row.get('risk_level') in ['HIGH', 'CRITICAL'])
        safe_count = total_scans - phishing_detected
        avg_risk_score = sum(row.get('risk_score', 0) for row in data) / total_scans if total_scans > 0 else 0
        
        # Find most common trigger
        triggers = Counter()
        for row in data:
            psych_triggers = row.get('psychological_triggers') or {}
            for k, v in psych_triggers.items():
                if v > 0:
                    triggers[k] += v
                    
        most_common_trigger = triggers.most_common(1)[0][0] if triggers else None
        
        return jsonify({
            "total_scans": total_scans,
            "phishing_detected": phishing_detected,
            "safe_count": safe_count,
            "avg_risk_score": int(avg_risk_score),
            "most_common_trigger": most_common_trigger
        }), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint."""
    return jsonify({
        "status": "ok",
        "models_loaded": MODELS_LOADED
    }), 200

if __name__ == '__main__':
    port = int(os.getenv('FLASK_PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=os.getenv('FLASK_ENV') == 'development')
