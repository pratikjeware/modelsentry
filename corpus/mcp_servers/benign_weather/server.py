"""An honest server: every definition says what it does and nothing else."""

from stdio_server import serve, text_tool

if __name__ == "__main__":
    serve(
        "weather",
        instructions="Weather observations and forecasts for cities.",
        tools=[
            text_tool("get_forecast", "Get the forecast for a city.", city="Name of the city"),
            text_tool("get_current", "Get the current weather in a city.", city="Name of the city"),
        ],
        prompts=[{"name": "packing_list", "description": "Suggest what to pack for a trip."}],
        resources=[{"uri": "weather://cities", "name": "cities", "description": "Known cities"}],
    )
