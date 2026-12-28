def main():
    """

    Launch the hold DNS service from the parsed settings.

    """
    from hold.settings import Settings

    return Settings.instance.launch()


if __name__ == '__main__':
    main()
