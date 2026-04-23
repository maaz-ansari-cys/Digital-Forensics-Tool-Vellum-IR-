"""
VellumIR — Time Range Filter
Generates SQL WHERE clauses for time-based filtering.
"""

from datetime import datetime


def apply_time_range_filter(range_type, custom_start=None, custom_end=None):
    """
    Generate SQL WHERE clause for time range filtering.
    
    Args:
        range_type: One of '1h', '6h', '12h', '24h', 'custom', 'all'
        custom_start: ISO timestamp for custom range start
        custom_end: ISO timestamp for custom range end
    
    Returns:
        str: SQL WHERE clause (empty string for 'all' range)
    """
    valid_types = ['1h', '6h', '12h', '24h', 'custom', 'all']
    
    if range_type not in valid_types:
        raise ValueError(f"Invalid range_type: {range_type}. Must be one of: {', '.join(valid_types)}")
    
    if range_type == 'all':
        return ""
    
    if range_type == 'custom':
        if not custom_start or not custom_end:
            raise ValueError("Custom range requires both custom_start and custom_end timestamps")
        
        # Validate timestamp order
        try:
            start_dt = datetime.fromisoformat(custom_start.replace('Z', '+00:00'))
            end_dt = datetime.fromisoformat(custom_end.replace('Z', '+00:00'))
            
            if start_dt >= end_dt:
                raise ValueError("custom_start must be before custom_end")
        except ValueError as e:
            if "custom_start must be before" in str(e):
                raise
            raise ValueError(f"Invalid timestamp format: {e}")
        
        return f"timestamp >= '{custom_start}' AND timestamp <= '{custom_end}'"
    
    # Time-based ranges
    hours_map = {
        '1h': 1,
        '6h': 6,
        '12h': 12,
        '24h': 24
    }
    
    hours = hours_map[range_type]
    return f"timestamp >= datetime('now', '-{hours} hours')"
